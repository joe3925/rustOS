#include <errno.h>
#include <limits.h>
#include <pthread.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

_Thread_local int errno;

size_t strnlen(const char* s, size_t max_len) {
  size_t n = 0;

  while (s != NULL && n < max_len && s[n] != 0) {
    n++;
  }

  return n;
}

int strcmp(const char* lhs, const char* rhs) {
  while (*lhs != 0 && *lhs == *rhs) {
    lhs++;
    rhs++;
  }

  return (int)(unsigned char)*lhs - (int)(unsigned char)*rhs;
}

int strncmp(const char* lhs, const char* rhs, size_t n) {
  for (size_t i = 0; i < n; i++) {
    unsigned char a = (unsigned char)lhs[i];
    unsigned char b = (unsigned char)rhs[i];

    if (a != b || a == 0) {
      return (int)a - (int)b;
    }
  }

  return 0;
}

char* strstr(const char* haystack, const char* needle) {
  if (needle == NULL || needle[0] == 0) {
    return (char*)haystack;
  }

  if (haystack == NULL) {
    return NULL;
  }

  const size_t needle_len = strlen(needle);

  for (const char* h = haystack; *h != 0; h++) {
    if (strncmp(h, needle, needle_len) == 0) {
      return (char*)h;
    }
  }

  return NULL;
}

size_t wcslen(const wchar_t* s) {
  size_t n = 0;

  while (s != NULL && s[n] != 0) {
    n++;
  }

  return n;
}

static unsigned int rustos_digit(unsigned char value) {
  if (value >= '0' && value <= '9') {
    return value - '0';
  }
  if (value >= 'a' && value <= 'z') {
    return value - 'a' + 10;
  }
  if (value >= 'A' && value <= 'Z') {
    return value - 'A' + 10;
  }
  return 36;
}

long strtol(const char* nptr, char** endptr, int base) {
  if (endptr != NULL) {
    *endptr = (char*)nptr;
  }
  if (nptr == NULL || (base != 0 && (base < 2 || base > 36))) {
    errno = EINVAL;
    return 0;
  }

  const char* p = nptr;
  while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r' || *p == '\f' || *p == '\v') {
    p++;
  }
  const int negative = *p == '-';
  if (*p == '-' || *p == '+') {
    p++;
  }
  if ((base == 0 || base == 16) && p[0] == '0'
      && (p[1] == 'x' || p[1] == 'X') && rustos_digit((unsigned char)p[2]) < 16) {
    base = 16;
    p += 2;
  } else if (base == 0) {
    base = *p == '0' ? 8 : 10;
  }

  const char* digits = p;
  const unsigned long limit = negative ? (unsigned long)LONG_MAX + 1UL : (unsigned long)LONG_MAX;
  const unsigned long cutoff = limit / (unsigned int)base;
  const unsigned int cutlim = (unsigned int)(limit % (unsigned int)base);
  unsigned long value = 0;
  int overflow = 0;
  for (;;) {
    const unsigned int digit = rustos_digit((unsigned char)*p);
    if (digit >= (unsigned int)base) {
      break;
    }
    if (value > cutoff || (value == cutoff && digit > cutlim)) {
      overflow = 1;
    } else if (!overflow) {
      value = value * (unsigned int)base + digit;
    }
    p++;
  }
  if (endptr != NULL && p != digits) {
    *endptr = (char*)p;
  }
  if (overflow) {
    errno = ERANGE;
    return negative ? LONG_MIN : LONG_MAX;
  }
  if (negative) {
    return value == (unsigned long)LONG_MAX + 1UL ? LONG_MIN : -(long)value;
  }
  return (long)value;
}

char* getenv(const char* name) {
  (void)name;
  return NULL;
}

long pathconf(const char* path, int name) {
  (void)path;
  (void)name;
  return -1;
}

char* realpath(const char* restrict path, char* restrict resolved_path) {
  (void)path;
  (void)resolved_path;

  errno = ENOTSUP;
  return NULL;
}

_Noreturn void abort(void) {
  __builtin_trap();

  for (;;) {}
}

int pthread_mutex_init(pthread_mutex_t* mutex, const void* attr) {
  (void)attr;

  if (mutex == NULL) {
    return EINVAL;
  }

  atomic_store_explicit(&mutex->state, 0, memory_order_relaxed);
  return 0;
}

int pthread_mutex_trylock(pthread_mutex_t* mutex) {
  uintptr_t expected = 0;

  return atomic_compare_exchange_strong_explicit(
    &mutex->state,
    &expected,
    1,
    memory_order_acquire,
    memory_order_relaxed
  ) ? 0 : EAGAIN;
}

static inline void rustos_cpu_relax(void) {
#if defined(__x86_64__) || defined(_M_X64)
  __asm__ volatile("pause" ::: "memory");
#elif defined(__aarch64__) || defined(_M_ARM64)
  __asm__ volatile("yield" ::: "memory");
#else
  atomic_signal_fence(memory_order_seq_cst);
#endif
}

int pthread_mutex_lock(pthread_mutex_t* mutex) {
  while (pthread_mutex_trylock(mutex) != 0) {
    rustos_cpu_relax();
  }

  return 0;
}

int pthread_mutex_unlock(pthread_mutex_t* mutex) {
  atomic_store_explicit(&mutex->state, 0, memory_order_release);
  return 0;
}

int pthread_mutex_destroy(pthread_mutex_t* mutex) {
  (void)mutex;
  return 0;
}
