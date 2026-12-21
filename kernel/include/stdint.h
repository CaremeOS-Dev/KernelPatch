#ifndef _KP_STDINT_H_
#define _KP_STDINT_H_

#ifndef NULL
#define NULL 0
#endif

typedef signed char int8_t;
typedef unsigned char uint8_t;
typedef signed short int16_t;
typedef unsigned short uint16_t;
typedef signed int int32_t;
typedef unsigned int uint32_t;
/*
 * 64-bit types are width-and-type sensitive here:
 *  - Upstream (LP64: arm64 / x86_64) typedefs them as `long`, and that exact
 *    type matters: include/symbol.h declares `extern unsigned long
 *    link_base_addr` while base/start.c defines it as `uint64_t`.  If
 *    uint64_t were `long long` on LP64 that is a "conflicting types" error.
 *  - The AArch32 port (ILP32, `long` is 32-bit) needs `long long` for real
 *    64-bit values.
 * Pick by data model, not by a fixed typedef.
 */
#if defined(__LP64__) || defined(_LP64)
typedef signed long int64_t;
typedef unsigned long uint64_t;
#else
typedef signed long long int64_t;
typedef unsigned long long uint64_t;
#endif

typedef uint64_t u64;
typedef int64_t s64;
typedef uint32_t u32;
typedef int32_t s32;
typedef uint16_t u16;
typedef int16_t s16;
typedef uint8_t u8;
typedef int8_t s8;

typedef long ptrdiff_t;

typedef unsigned long size_t;
typedef long ssize_t;
typedef unsigned long uintptr_t;

typedef long intmax_t;
typedef unsigned long uintmax_t;

#endif