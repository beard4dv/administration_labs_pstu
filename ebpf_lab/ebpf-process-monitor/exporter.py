#!/usr/bin/env python3

import os
import re
import signal
import subprocess
import threading
import time

from prometheus_client import (
    CollectorRegistry,
    Counter,
    Gauge,
    disable_created_metrics,
    start_http_server,
)

# Отключаем дополнительные метрики *_created
disable_created_metrics()

# Собственный реестр, только наши eBPF-метрики
registry = CollectorRegistry()

# Метрика текущего количества процессов
processes_gauge = Gauge(
    "ebpf_processes",
    "Current number of processes from eBPF",
    registry=registry
)

# Метрика текущего количества потоков
threads_gauge = Gauge(
    "ebpf_threads",
    "Current number of threads from eBPF",
    registry=registry
)

# Словарь соответствия названий переменных bpftrace названиям метрик Prometheus
metric_names = {
    "@context_switches": "ebpf_context_switches_total",
    "@hardirq_entries": "ebpf_hardirq_entries_total",
    "@softirq_entries": "ebpf_softirq_entries_total",
    "@network_rx_bytes": "ebpf_network_rx_bytes_total",
    "@network_tx_bytes": "ebpf_network_tx_bytes_total",
    "@fs_read_bytes": "ebpf_fs_read_bytes_total",
    "@fs_write_bytes": "ebpf_fs_write_bytes_total",
}

# Накопительный счётчик Counter для каждого показателя
counters = {
    key: Counter(
        name.removesuffix("_total"),
        f"Cumulative eBPF metric: {key}",
        registry=registry
    )
    for key, name in metric_names.items()
}

# Метрика состояния сборщика процессов и потоков
process_collector_up = Gauge(
    "ebpf_process_collector_up",
    "Whether process collector is running",
    registry=registry
)

# Метрика состояния сборщика системных событий bpftrace
event_collector_up = Gauge(
    "ebpf_event_collector_up",
    "Whether bpftrace collector is running",
    registry=registry
)

# Метрика времени получения последнего набора данных bpftrace
last_event_update = Gauge(
    "ebpf_event_last_update_timestamp_seconds",
    "Last complete bpftrace snapshot",
    registry=registry
)

running = True # Флаг работы экспортера
children = [] # Список запущенных дочерних процессов
children_lock = threading.Lock() 

# Для обработки строк вывода bpftrace
line_pattern = re.compile(r"^(@[a-zA-Z0-9_]+):\s*(\d+)\s*$")

# Запуск дочернего процеса 
def launch(command):
    # Запуск внешней программы
    proc = subprocess.Popen(
        command,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        bufsize=1
    )

    with children_lock:
        children.append(proc)

    return proc

# Сбор текущего количества процессов и потоков
def collect_processes():
    try:
        # Запуск программы на C(libbpf, BPF Task Iterator)
        proc = launch(["./processes"]) 
        process_collector_up.set(1)
        
        # Чтение строки вывода программы
        for line in proc.stdout:
            if not running:
                break

            parts = line.strip().split()

            if len(parts) != 2:
                if line.strip():
                    print(
                        "[WARN] Process collector:",
                        line.strip(),
                        flush=True
                    )
                continue
            
            try:
                processes, threads = map(int, parts)
            except ValueError:
                continue

            # Обновление метрики Prometheus
            processes_gauge.set(processes)
            threads_gauge.set(threads)

    except Exception as exc:
        print(f"[ERROR] Process collector: {exc}", flush=True)

    finally:
        process_collector_up.set(0)

# Сбор системных событий с помощью bpftrace
def collect_events():
    try:
        # Запуск bpftrace со скриптом monitoring.bt
        proc = launch([
            "bpftrace",
            "-B",
            "line",
            "monitoring.bt"
        ])

        event_collector_up.set(1)
        
        previous = {name: 0 for name in metric_names} # Словарь предыдущих значений накопительных счётчиков
        snapshot = {} # Словарь для временного хранения текущего набора показателей от bpftrace

        # Чтение строки вывода bpftrace
        for line in proc.stdout:
            if not running:
                break

            line = line.strip() # Удаление пробелов по краям строки
            
            # Проверка на маркер SNAPSHOT_END от monitoring.bt (используется как признак окончания набора данных)
            if line == "SNAPSHOT_END":
                # Перебор полученных показателей
                for key, value in snapshot.items():
                    old = previous[key]

                    if value >= old:
                        counters[key].inc(value - old)
                    else:
                        counters[key].inc(value)

                    previous[key] = value
                
                snapshot.clear() # Очищение временного словаря перед получением
                last_event_update.set(time.time()) # Сохраняем время последнего обработанного набора данных
                continue

            match = line_pattern.match(line) # Проверка строки на соответствие

            if match:
                name = match.group(1) # Извлеченин названия переменной bpftrace
                value = int(match.group(2)) # Извлечение значения и преобразование его в целое число
                
                # Условие сохранения показателей
                if name in metric_names:
                    snapshot[name] = value
            
            # Вывод прочих непустых сообщений bpftrace в терминал
            elif line and not line.startswith("Attaching"):
                print(f"[bpftrace] {line}", flush=True)

    except Exception as exc:
        print(f"[ERROR] bpftrace collector: {exc}", flush=True)

    finally:
        event_collector_up.set(0)

# Функция остановки экспортера
def stop(signum, frame):
    global running
    running = False

    with children_lock:
        for proc in children:
            if proc.poll() is None:
                proc.terminate()


def main():
    os.chdir(os.path.dirname(os.path.abspath(__file__))) # Указывеаем рабочий каталог для exporter.py

    # Регистрация обработчиков сигналов завершения
    signal.signal(signal.SIGINT, stop)
    signal.signal(signal.SIGTERM, stop)

    # Запуск HTTP-сервера для Prometheus
    start_http_server(
        8000,
        addr="0.0.0.0",
        registry=registry
    )

    print("""
+-------------------+
|   eBPF exporter   |
+-------------------+

http://localhost:8000/metrics

Остановить выполнение - Ctrl+C.
""", flush=True)

    # Запуск двух потоков для программы на C и bpftrace
    workers = [
        threading.Thread(
            target=collect_processes,
            daemon=True
        ),
        threading.Thread(
            target=collect_events,
            daemon=True
        )
    ]

    for worker in workers:
        worker.start()

    try:
        # Условие работы основного потока (нет сигнала завершения, есть активный рабочий поток)
        while running and any(w.is_alive() for w in workers):
            time.sleep(1)

    finally:
        stop(None, None) # Флаг завершения

        # Ожидание завершения каждого рабочего потока
        for worker in workers:
            worker.join(timeout=5)
        
        # Блокируем список дочерних процессов
        with children_lock:
            for proc in children:
                if proc.poll() is None:
                    proc.kill()
                proc.wait()


if __name__ == "__main__":
    main()
