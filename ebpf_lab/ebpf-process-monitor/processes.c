#include <stdio.h>
#include <stdint.h>
#include <unistd.h>
#include <signal.h>
#include <errno.h>
#include <bpf/libbpf.h>
#include <bpf/bpf.h>

//структура для хранения количества процессов и потоков
struct task_counts {
    uint64_t processes;
    uint64_t threads;
};

//флаг для продолжения работы программы
static volatile sig_atomic_t running = 1;

//обработчик сигналов завершения программы
static void stop_monitoring(int sig)
{
    (void)sig;
    running = 0;
}

int main(void)
{
    struct bpf_object *obj = NULL; //указатель на объект ebpf
    struct bpf_program *prog; //указатель на ebpf программу внутри объекта
    struct bpf_link *link = NULL; //объект привязки BPF Task Iterator
    struct task_counts counts = {0}; //структура для получения результатов подсчёта.

    int map_fd, iter_fd; //дескриптор BPF карты и дескриптор итератора
    uint32_t key = 0; //ключ единственного элемента BPF-карты
    int exit_code = 1; //код завершения

    signal(SIGINT, stop_monitoring); //обработчики сигналов
    signal(SIGTERM, stop_monitoring);

    obj = bpf_object__open_file("processes.bpf.o", NULL); //открываем скомпилированный объект eBPF
    //проверяем успешность открытия объекта
    if (!obj || libbpf_get_error(obj)) {
        fprintf(stderr, "Failed to open BPF object\n");
        return 1;
    }

    //загружаем ebpf программу и bpf карту в ядро
    if (bpf_object__load(obj)) {
        fprintf(stderr, "Failed to load BPF object\n");
        goto cleanup;
    }

    //находим ebpf программу по имени функции
    prog = bpf_object__find_program_by_name(
        obj, "count_processes"
    );

    //проверяем найдена ли программа найдена
    if (!prog) {
        fprintf(stderr, "BPF program not found\n");
        goto cleanup;
    }

    
    link = bpf_program__attach_iter(prog, NULL); //создаём привязку BPF Task Iterator
    
    //проверяем успешность создания привязки
    if (!link || libbpf_get_error(link)) {
        fprintf(stderr, "Failed to attach iterator\n");
        link = NULL;
        goto cleanup;
    }

    //получаем файловый дескриптор bpf карты
    map_fd = bpf_object__find_map_fd_by_name(
        obj, "task_counts_map"
    );

    //проверяем найдена ли карта
    if (map_fd < 0) {
        fprintf(stderr, "BPF map not found\n");
        goto cleanup;
    }

    //основной цикл мониторинга
    while (running) {
        counts = (struct task_counts){0}; //обнуляем локальные значения счётчиков

        //записываем нулевые значения в BPF-карту
        if (bpf_map_update_elem(
                map_fd, &key, &counts, BPF_ANY) != 0) {
            perror("bpf_map_update_elem");
            goto cleanup;
        }

        iter_fd = bpf_iter_create(bpf_link__fd(link)); //создаём файловый дескриптор итератора
        if (iter_fd < 0) {
            perror("bpf_iter_create");
            goto cleanup;
        }

        char buffer[4096]; //буфер для чтения данных из итератора
        ssize_t n;

        //цикл чтения итератора
        while ((n = read(iter_fd, buffer, sizeof(buffer))) > 0) {
        }

        int read_errno = errno; //сохранение errno до вызова close()
        close(iter_fd);

        //проверяем наличие ошибки при чтении
        if (n < 0) {
            errno = read_errno;
            perror("read iterator");
            goto cleanup;
        }

        //получаем итоговые значения счётчиков из бпф карты после завершения обхода задач
        if (bpf_map_lookup_elem(
                map_fd, &key, &counts) != 0) {
            perror("bpf_map_lookup_elem");
            goto cleanup;
        }

        //выводим количество процессов и потоков
        printf("%llu %llu\n",
               (unsigned long long)counts.processes,
               (unsigned long long)counts.threads);

        fflush(stdout); //принудительно отправляем данные в stdout

        //кулдаун 5 секунд
        for (int i = 0; i < 5 && running; i++)
            sleep(1);
    }

    exit_code = 0;

cleanup:
    bpf_link__destroy(link); //удаляем привязку BPF Task Iterator
    bpf_object__close(obj); //закрываем объект eBPF и освобождаем связанные с ним ресурсы libbpf
    return exit_code;
}
