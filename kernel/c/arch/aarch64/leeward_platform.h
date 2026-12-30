#pragma once

#define LEEWARD_PERCPU_LOAD "ldr %0, [x18, #%c1]"
#define LEEWARD_PERCPU_STORE "str %0, [x18, #%c1]"

static inline void leeward_cpu_relax(void) {
  __asm__ volatile("yield" ::: "memory");
}
