#include "netlink_defines.h"
#include "shared.h"
#include "socket_defines.h"
#include "vmlinux.h"

#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <linux/errno.h>

const char LICENSE[] SEC("license") = "GPL";

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(key_size, 0);
    __uint(value_size, 0);
    __uint(max_entries, 4096);
} EVENTS SEC(".maps");

// You can whitelist additional UIDs here
static __always_inline bool is_allowed_user(u32 uid) { return uid == 0; }

static __always_inline void log_event(u32 uid, bool xfrm) {
    struct Event *event = bpf_ringbuf_reserve(&EVENTS, sizeof(struct Event), 0);
    if (event != NULL) {
        event->pid = bpf_get_current_pid_tgid() >> 32;
        event->uid = uid;
        event->xfrm = xfrm;
        bpf_get_current_comm(&event->comm, sizeof(event->comm));
        bpf_ringbuf_submit(event, 0);
    }
}

SEC("lsm/socket_create")
int BPF_PROG(deny_socket_create, int family, int type, int protocol, int kern,
             int ret) {
    if (ret != 0) {
        return ret;
    }

    if (kern != 0) {
        return 0;
    }

    const u32 uid = bpf_get_current_uid_gid() & 0xFFFFFFFF;
    if (is_allowed_user(uid)) {
        return 0;
    }

    switch (family) {
    case AF_NETLINK:
        switch (protocol) {
        case NETLINK_XFRM:
            log_event(uid, true);
            return -EACCES;
        default:
            break;
        }
        break;
    case AF_RXRPC:
        log_event(uid, false);
        return -EACCES;
    default:
        break;
    }

    return 0;
}
