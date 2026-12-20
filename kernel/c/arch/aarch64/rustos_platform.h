#pragma once

#define RUSTOS_PERCPU_LOAD "ldr %0, [x18, #%c1]"
#define RUSTOS_PERCPU_STORE "str %0, [x18, #%c1]"

static inline void rustos_cpu_relax(void) {
  __asm__ volatile("yield" ::: "memory");
}
