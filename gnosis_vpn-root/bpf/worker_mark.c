// Marks every socket created in the worker cgroup, so the killswitch and policy routing know the worker by identity.
#include <linux/bpf.h>

#define SEC(name) __attribute__((section(name), used))

// Root writes the mark at load time; it keeps one source for the value.
volatile const __u32 WORKER_MARK = 0;

SEC("cgroup/sock_create")
int worker_mark(struct bpf_sock *sock)
{
    sock->mark = WORKER_MARK;
    return 1;
}

char _license[] SEC("license") = "GPL";
