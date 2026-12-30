#pragma once

#define LEEWARD_PERCPU_LOAD "movq %%gs:%c1, %0"
#define LEEWARD_PERCPU_STORE "movq %0, %%gs:%c1"

static inline void leeward_cpu_relax(void) {
  __asm__ volatile("pause" ::: "memory");
}
