/* NATIVE-01 sealed libarchive 3.9.0dev configuration header (Windows/MSVC).
 *
 * Provenance
 *   Source:   artifacts/native_asan_probe_2026-11-03/manual_build/probe_config.h
 *   Build:    hand-built config selected via libarchive's own
 *             -DPLATFORM_CONFIG_H escape hatch (archive_platform.h), used by
 *             the verified native build documented in
 *             artifacts/native_asan_probe_2026-11-03/REPORT.md:
 *             clang 23.1.2 (x86_64-pc-windows-msvc), MSVC 14.44,
 *             Windows SDK 10.0.26100, ASan runtime proven by a real
 *             heap-buffer-overflow probe.
 *   Basis:    134 libarchive .c files compiled with this header into a static
 *             library (compiled_ok=134 failed=0) and smoke-linked. Each delta
 *             below was forced by a real compile/link error:
 *               - ssize_t/pid_t/uid_t/gid_t/mode_t/id_t typedefs
 *               - __LIBARCHIVE_CONFIG_H_INCLUDED guard expected by
 *                 archive_digest_private.h
 *               - no HAVE_DECL_SSIZE_MAX (UCRT lacks it; keep the fallback)
 *               - timezone is a function on UCRT -> _timezone macro
 *               - HAVE_WCSLEN avoids a duplicate wcslen symbol at link
 *   Integrity: this file is sealed. Its sha256 is pinned in
 *             src/vulnagent/fuzz/native_spec.py; a missing file or a hash
 *             mismatch refuses startup instead of compiling with source
 *             defaults. Do not edit without re-running the verified build and
 *             updating the pinned digest.
 *
 * Only positive facts are defined here; every optional third-party format
 * library is intentionally left undefined so its #ifdef guard stays off.
 */
#ifndef __LIBARCHIVE_CONFIG_H_INCLUDED
#define __LIBARCHIVE_CONFIG_H_INCLUDED 1
#endif

/* Whole-file guard so it can also be force-included (-include) into harness
 * translation units that use ssize_t without pulling libarchive internals. */
#ifndef PROBE_CONFIG_H_INCLUDED
#define PROBE_CONFIG_H_INCLUDED 1

#define SIZEOF_INT 4
#define SIZEOF_LONG 4
#define SIZEOF_LONG_LONG 8
#define SIZEOF_SHORT 2
#define SIZEOF_WCHAR_T 2

#define HAVE_INTTYPES_H 1
#define HAVE_STDINT_H 1
#define HAVE_STDLIB_H 1
#define HAVE_STRING_H 1
#define HAVE_CTYPE_H 1
#define HAVE_ERRNO_H 1
#define HAVE_LIMITS_H 1
#define HAVE_STDARG_H 1
#define HAVE_SYS_STAT_H 1
#define HAVE_SYS_TYPES_H 1
#define HAVE_TIME_H 1
#define HAVE_WCHAR_H 1
#define HAVE_LOCALE_H 1
#define HAVE_IO_H 1
#define HAVE_WINDOWS_H 1
#define HAVE_PROCESS_H 1
#define HAVE_DIRECT_H 1
#define HAVE_FCNTL_H 1
#define HAVE_SIGNAL_H 1

#define HAVE_DECL_SIZE_MAX 1
#define HAVE_DECL_UINT32_MAX 1
#define HAVE_DECL_INT32_MAX 1
#define HAVE_DECL_INT32_MIN 1
#define HAVE_DECL_UINT64_MAX 1
#define HAVE_DECL_INT64_MAX 1
#define HAVE_DECL_INT64_MIN 1
#define HAVE_DECL_UINTMAX_MAX 1
#define HAVE_DECL_INTMAX_MAX 1
#define HAVE_DECL_INTMAX_MIN 1

#define HAVE_SNPRINTF 1
#define HAVE_VSNPRINTF 1
#define HAVE_STRERROR 1
#define HAVE_MEMCPY 1
#define HAVE_MEMMOVE 1
#define HAVE_MEMSET 1
#define HAVE_STRCHR 1
#define HAVE_STRRCHR 1
#define HAVE_WCSLEN 1

/* MSVC/UCRT lacks these POSIX scalar types; libarchive's generated config.h
 * normally provides them for Windows, and this hand-built config must too. */
#if defined(_WIN32) && !defined(__CYGWIN__)
typedef __int64 ssize_t;
typedef int pid_t;
typedef unsigned int uid_t;
typedef unsigned int gid_t;
typedef unsigned int mode_t;
typedef unsigned int id_t;
/* UCRT exposes the timezone offset as the _timezone macro, not a variable. */
#define timezone _timezone
#endif

#endif /* PROBE_CONFIG_H_INCLUDED */
