#ifndef PROTEUS_TRACE_H
#define PROTEUS_TRACE_H

/**
 * @file trace.h
 * @brief Deterministic PROTEUS_TRACE diagnostic logging macro (Rule 3).
 *
 * Emits structured trace lines to stderr:
 *   [PROTEUS][tid=<tid>][PKRU=0x<hex>][v=<var>][nonce=0x<hex64>][gq=<cnt>] <msg>
 */

#include <inttypes.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <unistd.h>

#ifdef __cplusplus
extern "C" {
#endif

#ifndef PROTEUS_TRACE_ENABLED
#define PROTEUS_TRACE_ENABLED 1
#endif

/**
 * @brief Return the current thread ID portably across C11/GNU environments.
 */
__attribute__((unused))
static inline long proteus_trace_tid(void) {
#if defined(_GNU_SOURCE)
    return (long)gettid();
#else
    return (long)getpid();
#endif
}

/**
 * @brief Format-checked deterministic trace emitter.
 */
__attribute__((unused, format(printf, 5, 6)))
static inline void proteus_trace_emit(uint32_t pkru,
                                      unsigned int variant,
                                      uint64_t nonce,
                                      unsigned int gq_count,
                                      const char *fmt,
                                      ...) {
    va_list args;

    fprintf(stderr,
            "[PROTEUS][tid=%ld][PKRU=0x%08x][v=%u][nonce=0x%016" PRIx64 "][gq=%u] ",
            proteus_trace_tid(),
            pkru,
            variant,
            nonce,
            gq_count);

    va_start(args, fmt);
    vfprintf(stderr, fmt, args);
    va_end(args);

    fputc('\n', stderr);
}

#if PROTEUS_TRACE_ENABLED
/**
 * @brief Emit a deterministic Proteus trace record to stderr.
 *
 * Usage: PROTEUS_TRACE(pkru, variant_idx, nonce, ghost_q_len, "msg %d", val);
 */
#define PROTEUS_TRACE(pkru, variant, nonce, gq_count, ...)                  \
    do {                                                                    \
        proteus_trace_emit((uint32_t)(pkru),                                \
                           (unsigned int)(variant),                         \
                           (uint64_t)(nonce),                               \
                           (unsigned int)(gq_count),                        \
                           __VA_ARGS__);                                    \
    } while (0)
#else
#define PROTEUS_TRACE(pkru, variant, nonce, gq_count, ...)                  \
    do {                                                                    \
        (void)(pkru);                                                       \
        (void)(variant);                                                    \
        (void)(nonce);                                                      \
        (void)(gq_count);                                                   \
    } while (0)
#endif

#ifdef __cplusplus
}
#endif

#endif /* PROTEUS_TRACE_H */
