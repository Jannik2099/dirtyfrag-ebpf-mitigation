#pragma once

#include "vmlinux.h" // IWYU pragma: keep

#ifndef TASK_COMM_LEN
// undefined on some older kernels?
#define TASK_COMM_LEN 16
#endif

struct Event {
    uint32_t pid;
    uint32_t uid;
    bool xfrm;
    unsigned char comm[TASK_COMM_LEN];
};
