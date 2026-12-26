/* SPDX-License-Identifier: BSD-3-Clause
 * For tools/scan_gui.sh, with LD_PRELOAD: CLOCK_BOOTTIME runs ahead by as many
 * seconds as the file $NPW_CLOCK says. The program then behaves as after a
 * pause, or after a sleep, without anybody waiting for it. */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

int clock_gettime(clockid_t id, struct timespec *t) {
    int rc = (int)syscall(SYS_clock_gettime, id, t);
    if (rc || id != CLOCK_BOOTTIME) return rc;
    const char *name = getenv("NPW_CLOCK");
    FILE *f = name ? fopen(name, "re") : NULL;
    long ahead = 0;
    if (f) {
        if (fscanf(f, "%ld", &ahead) == 1) t->tv_sec += ahead;
        fclose(f);
    }
    return 0;
}
