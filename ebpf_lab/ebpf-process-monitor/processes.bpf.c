#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>

char LICENSE[] SEC("license") = "GPL";

//структура для хранения количества процессов и потоков
struct task_counts {
    __u64 processes;
    __u64 threads;
};

//объявление BPF-карты для хранения результатов подсчёта
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct task_counts);
} task_counts_map SEC(".maps");

//eBPF Task Iterator перебирает задачи ядра Linux
SEC("iter/task")
int count_processes(struct bpf_iter__task *ctx)
{
    struct task_struct *task = ctx->task;
    if (!task)
        return 0;

    __u32 key = 0;
    struct task_counts *counts =
        bpf_map_lookup_elem(&task_counts_map, &key);

    if (!counts)
        return 0;

    __u32 pid = BPF_CORE_READ(task, pid);
    __u32 tgid = BPF_CORE_READ(task, tgid);

    __sync_fetch_and_add(&counts->threads, 1);

    if (pid == tgid)
        __sync_fetch_and_add(&counts->processes, 1);

    return 0;
}
