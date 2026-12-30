#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "mimalloc.h"
#include "mimalloc/prim.h"

static size_t leeward_page_size;

extern void* leeward_mi_os_alloc(size_t size, size_t alignment);
extern void leeward_mi_os_free(void* addr, size_t size);
extern bool leeward_mi_os_commit(void* addr, size_t size);
extern bool leeward_mi_os_decommit(void* addr, size_t size);
extern bool leeward_mi_is_precommitted(void* addr, size_t size);
extern size_t leeward_mi_physical_memory_kib(void);
extern void leeward_mi_memory_geometry(size_t* page_size, size_t* address_bits);
extern uint64_t leeward_mi_clock_now(void);
extern bool leeward_mi_random_buf(void* buf, size_t len);
extern void leeward_mi_out_stderr(const char* msg);
extern void leeward_mi_thread_yield(void);

bool leeward_mi_manage_arena(void* start, size_t size) {
  return mi_manage_os_memory(start, size, false, false, false, -1);
}

static size_t leeward_max_size(size_t a, size_t b) {
  return a > b ? a : b;
}

void _mi_prim_mem_init(mi_os_mem_config_t* config) {
  if (config == NULL) {
    return;
  }

  size_t address_bits;
  leeward_mi_memory_geometry(&leeward_page_size, &address_bits);
  config->page_size = leeward_page_size;
  config->large_page_size = 0;
  config->alloc_granularity = leeward_page_size;
  config->physical_memory_in_kib = leeward_mi_physical_memory_kib();
  config->virtual_address_bits = address_bits;
  config->has_overcommit = false;
  config->has_partial_free = false;
  config->has_virtual_reserve = false;
}

int _mi_prim_alloc(
  void* hint_addr,
  size_t size,
  size_t try_alignment,
  bool commit,
  bool allow_large,
  bool* is_large,
  bool* is_zero,
  void** addr
) {
  (void)hint_addr;
  (void)commit;
  (void)allow_large;

  if (is_large != NULL) {
    *is_large = false;
  }

  if (is_zero != NULL) {
    *is_zero = false;
  }

  if (addr == NULL) {
    return ENOMEM;
  }

  const size_t alignment = leeward_max_size(try_alignment, leeward_page_size);
  void* p = leeward_mi_os_alloc(size, alignment);

  *addr = p;

  return p == NULL ? ENOMEM : 0;
}

int _mi_prim_free(void* addr, size_t size) {
  leeward_mi_os_free(addr, size);
  return 0;
}

int _mi_prim_commit(void* addr, size_t size, bool* is_zero) {
  if (!leeward_mi_is_precommitted(addr, size) && !leeward_mi_os_commit(addr, size)) {
    return ENOMEM;
  }

  if (is_zero != NULL) {
    *is_zero = false;
  }

  return 0;
}

int _mi_prim_decommit(void* addr, size_t size, bool* needs_recommit) {
  const bool precommitted = leeward_mi_is_precommitted(addr, size);
  if (!precommitted && !leeward_mi_os_decommit(addr, size)) {
    return ENOMEM;
  }

  if (needs_recommit != NULL) {
    *needs_recommit = !precommitted;
  }

  return 0;
}

int _mi_prim_reset(void* addr, size_t size) {
  (void)addr;
  (void)size;
  return 0;
}

int _mi_prim_reuse(void* addr, size_t size) {
  (void)addr;
  (void)size;
  return 0;
}

int _mi_prim_protect(void* addr, size_t size, bool protect) {
  (void)addr;
  (void)size;
  (void)protect;
  return 0;
}

int _mi_prim_alloc_huge_os_pages(
  void* hint_addr,
  size_t size,
  int numa_node,
  bool* is_zero,
  void** addr
) {
  (void)hint_addr;
  (void)size;
  (void)numa_node;

  if (is_zero != NULL) {
    *is_zero = false;
  }

  if (addr != NULL) {
    *addr = NULL;
  }

  leeward_mi_out_stderr("MIMALLOC ALLOC_HUGE FAILED: reason=Not supported in Leeward platform\n");

  return ENOMEM;
}

size_t _mi_prim_numa_node(void) {
  return 0;
}

size_t _mi_prim_numa_node_count(void) {
  return 1;
}

mi_msecs_t _mi_prim_clock_now(void) {
  return (mi_msecs_t)leeward_mi_clock_now();
}

void _mi_prim_process_info(mi_process_info_t* pinfo) {
  if (pinfo == NULL) {
    return;
  }

  pinfo->elapsed = leeward_mi_clock_now();
  pinfo->utime = 0;
  pinfo->stime = 0;
  pinfo->current_rss = 0;
  pinfo->peak_rss = 0;
  pinfo->current_commit = 0;
  pinfo->peak_commit = 0;
  pinfo->page_faults = 0;
}

void _mi_prim_out_stderr(const char* msg) {
  leeward_mi_out_stderr(msg);
}

bool _mi_prim_getenv(const char* name, char* result, size_t result_size) {
  (void)name;

  if (result != NULL && result_size != 0) {
    result[0] = 0;
  }

  return false;
}

bool _mi_prim_random_buf(void* buf, size_t buf_len) {
  return leeward_mi_random_buf(buf, buf_len);
}

void _mi_prim_thread_init_auto_done(void) {}

void _mi_prim_thread_done_auto_done(void) {}

void _mi_prim_thread_associate_default_heap(mi_heap_t* heap) {
  (void)heap;
}

void _mi_prim_thread_yield(void) {
  leeward_mi_thread_yield();
}

bool _mi_is_redirected(void) {
  return false;
}

bool _mi_allocator_init(const char** message) {
  if (message != NULL) {
    *message = NULL;
  }

  return true;
}

void _mi_allocator_done(void) {}
