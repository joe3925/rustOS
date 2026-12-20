#pragma once

#define RUSTOS_PERCPU_LOAD "movq %%gs:%c1, %0"
#define RUSTOS_PERCPU_STORE "movq %0, %%gs:%c1"

static inline void rustos_cpu_relax(void) {
  __asm__ volatile("pause" ::: "memory");
}
