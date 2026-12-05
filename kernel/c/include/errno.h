#ifndef RUSTOS_ERRNO_H
#define RUSTOS_ERRNO_H

extern _Thread_local int errno;

#define EAGAIN 11
#define ENOMEM 12
#define EFAULT 14
#define EINVAL 22
#define ERANGE 34
#define EOVERFLOW 75
#define ENOTSUP 95

#endif
