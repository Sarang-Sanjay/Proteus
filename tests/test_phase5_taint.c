/**
 * @file test_phase5_taint.c
 * @brief Phase 5 Layer 0 Causalis Engine verification & telemetry suite:
 *        byte-level PKEY 1 shadow taint, PDG bulk summaries, implicit-flow
 *        suppression, CET sanitize gate, SipHash-2-4 MACs, morphed timeline
 *        integration, and publication benchmarks.
 */

#include <inttypes.h>
#include <math.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <time.h>

#include "proteus/causal_taint.h"
#include "proteus/compiler_rt.h"
#include "proteus/morph.h"
#include "proteus/pkru_cet.h"
#include "proteus/proteus_abi.h"
#include "proteus/timeline.h"
#include "proteus/trace.h"

#define TEST_ASSERT(cond)                                                  \
    do {                                                                   \
        if (!(cond)) {                                                     \
            fprintf(stderr, "[FAIL] %s:%d: assertion failed: %s\n",        \
                    __FILE__, __LINE__, #cond);                            \
            exit(EXIT_FAILURE);                                            \
        }                                                                  \
    } while (0)

static bool pkey1_is_sealed(void) {
    return (proteus_rdpkru() & PROTEUS_PKRU_PKEY1_MASK) ==
           PROTEUS_PKRU_PKEY1_LOCK;
}

/* =========================================================================
 * Compiler-Instrumented Kernels (TaintInstrumenter + ProteusPass)
 * ========================================================================= */

PROTEUS_TAINT_ATTR
static void p5_implicit_flow_kernel(const int *tainted_in,
                                    int *explicit_out,
                                    int *clean_out) {
    int v = *tainted_in;
    *explicit_out = v + 1;
    if (v != 0) {
        *clean_out = 42;
    }
}

PROTEUS_TAINT_ATTR PROTEUS_MORPH_ATTR __attribute__((used))
static uint32_t p5_morphed_taint_pipeline(uint8_t *dst,
                                          const uint8_t *src,
                                          size_t len,
                                          uint32_t *out_acc) {
    memcpy(dst, src, len);
    uint32_t acc = 0U;
    for (size_t i = 0U; i < len; ++i) {
        acc += (uint32_t)dst[i];
    }
    *out_acc = acc;
    return acc;
}

/* =========================================================================
 * Test 1: Byte-Level Taint Mark / Query / Clear Across Unaligned Multi-Page
 * ========================================================================= */

static void test_1_byte_taint_multipage(proteus_slab_t *slab) {
    proteus_causal_ctx_t ctx;
    TEST_ASSERT(proteus_causal_ctx_init(&ctx, slab) == PROTEUS_OK);
    TEST_ASSERT(pkey1_is_sealed());

    const size_t buf_len = 3U * PROTEUS_PAGE_SIZE;
    uint8_t *buf = (uint8_t *)mmap(
        NULL, buf_len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    TEST_ASSERT(buf != MAP_FAILED);

    /* Untouched page fast-path must return PROTEUS_TAINT_NONE without alloc. */
    uint8_t tag = 0xFFU;
    TEST_ASSERT(proteus_causal_get_taint(&ctx, buf + 17, &tag) == PROTEUS_OK);
    TEST_ASSERT(tag == PROTEUS_TAINT_NONE);
    TEST_ASSERT(ctx.mapped_pages == 0U);
    TEST_ASSERT(pkey1_is_sealed());

    /* Mark an unaligned span crossing page 0 -> page 1 -> page 2. */
    const size_t start_off = PROTEUS_PAGE_SIZE - 128U;
    const size_t mark_len = PROTEUS_PAGE_SIZE + 256U;
    TEST_ASSERT(proteus_causal_mark_taint(
                    &ctx, buf + start_off, mark_len, PROTEUS_TAINT_UNTRUSTED) ==
                PROTEUS_OK);
    TEST_ASSERT(ctx.mapped_pages == 3U);
    TEST_ASSERT(pkey1_is_sealed());

    /* Verify exact boundary bytes. */
    TEST_ASSERT(proteus_causal_get_taint(&ctx, buf + start_off - 1U, &tag) ==
                PROTEUS_OK);
    TEST_ASSERT(tag == PROTEUS_TAINT_NONE);

    TEST_ASSERT(proteus_causal_get_taint(&ctx, buf + start_off, &tag) ==
                PROTEUS_OK);
    TEST_ASSERT(tag == PROTEUS_TAINT_UNTRUSTED);

    TEST_ASSERT(proteus_causal_get_taint(
                    &ctx, buf + start_off + mark_len - 1U, &tag) == PROTEUS_OK);
    TEST_ASSERT(tag == PROTEUS_TAINT_UNTRUSTED);

    TEST_ASSERT(proteus_causal_get_taint(
                    &ctx, buf + start_off + mark_len, &tag) == PROTEUS_OK);
    TEST_ASSERT(tag == PROTEUS_TAINT_NONE);

    bool has_taint = false;
    TEST_ASSERT(proteus_causal_range_has_taint(
                    &ctx, buf + start_off, mark_len, &has_taint) == PROTEUS_OK);
    TEST_ASSERT(has_taint);

    /* Clear middle slice and re-verify. */
    TEST_ASSERT(proteus_causal_clear_taint(
                    &ctx, buf + PROTEUS_PAGE_SIZE, 64U) == PROTEUS_OK);
    TEST_ASSERT(proteus_causal_get_taint(
                    &ctx, buf + PROTEUS_PAGE_SIZE + 10U, &tag) == PROTEUS_OK);
    TEST_ASSERT(tag == PROTEUS_TAINT_NONE);
    TEST_ASSERT(proteus_causal_get_taint(
                    &ctx, buf + PROTEUS_PAGE_SIZE + 64U, &tag) == PROTEUS_OK);
    TEST_ASSERT(tag == PROTEUS_TAINT_UNTRUSTED);

    TEST_ASSERT(proteus_causal_clear_taint(&ctx, buf, buf_len) == PROTEUS_OK);
    TEST_ASSERT(proteus_causal_range_has_taint(&ctx, buf, buf_len, &has_taint) ==
                PROTEUS_OK);
    TEST_ASSERT(!has_taint);
    TEST_ASSERT(pkey1_is_sealed());

    (void)munmap(buf, buf_len);
    TEST_ASSERT(proteus_causal_ctx_destroy(&ctx) == PROTEUS_OK);
    TEST_ASSERT(pkey1_is_sealed());
    printf("[PASS] Test 1: Byte-level PKEY 1 shadow taint (unaligned/multi-page)\n");
}

/* =========================================================================
 * Test 2: PDG Bulk Summaries (memcpy / memmove overlap / memset)
 * ========================================================================= */

static void test_2_pdg_bulk_propagation(proteus_slab_t *slab) {
    proteus_causal_ctx_t ctx;
    TEST_ASSERT(proteus_causal_ctx_init(&ctx, slab) == PROTEUS_OK);

    uint8_t src[128];
    uint8_t dst[128];
    memset(src, 'A', sizeof(src));
    memset(dst, 0, sizeof(dst));

    /* Taint only bytes [16..48) in src. */
    TEST_ASSERT(proteus_causal_mark_taint(
                    &ctx, src + 16U, 32U, PROTEUS_TAINT_UNTRUSTED) ==
                PROTEUS_OK);
    TEST_ASSERT(proteus_causal_propagate_copy(&ctx, dst, src, sizeof(dst)) ==
                PROTEUS_OK);

    uint8_t tag = 0U;
    TEST_ASSERT(proteus_causal_get_taint(&ctx, dst + 15U, &tag) == PROTEUS_OK);
    TEST_ASSERT(tag == PROTEUS_TAINT_NONE);
    TEST_ASSERT(proteus_causal_get_taint(&ctx, dst + 16U, &tag) == PROTEUS_OK);
    TEST_ASSERT(tag == PROTEUS_TAINT_UNTRUSTED);
    TEST_ASSERT(proteus_causal_get_taint(&ctx, dst + 47U, &tag) == PROTEUS_OK);
    TEST_ASSERT(tag == PROTEUS_TAINT_UNTRUSTED);
    TEST_ASSERT(proteus_causal_get_taint(&ctx, dst + 48U, &tag) == PROTEUS_OK);
    TEST_ASSERT(tag == PROTEUS_TAINT_NONE);

    /* Overlapping memmove forward shift: dst+24 <- dst+16 (32 bytes -> [24..56)). */
    TEST_ASSERT(proteus_causal_propagate_copy(
                    &ctx, dst + 24U, dst + 16U, 32U) == PROTEUS_OK);
    TEST_ASSERT(proteus_causal_get_taint(&ctx, dst + 55U, &tag) == PROTEUS_OK);
    TEST_ASSERT(tag == PROTEUS_TAINT_UNTRUSTED);
    TEST_ASSERT(proteus_causal_get_taint(&ctx, dst + 56U, &tag) == PROTEUS_OK);
    TEST_ASSERT(tag == PROTEUS_TAINT_NONE);

    /* PDG memset clears dst taint cleanly. */
    TEST_ASSERT(proteus_causal_propagate_set(
                    &ctx, dst, sizeof(dst), PROTEUS_TAINT_NONE) == PROTEUS_OK);
    bool tainted = true;
    TEST_ASSERT(proteus_causal_range_has_taint(
                    &ctx, dst, sizeof(dst), &tainted) == PROTEUS_OK);
    TEST_ASSERT(!tainted);
    TEST_ASSERT(pkey1_is_sealed());

    TEST_ASSERT(proteus_causal_ctx_destroy(&ctx) == PROTEUS_OK);
    printf("[PASS] Test 2: PDG bulk propagation (memcpy/memmove/memset)\n");
}

/* =========================================================================
 * Test 3: Implicit-Flow Suppression vs Explicit Data-Flow Propagation
 * ========================================================================= */

static void test_3_implicit_flow_suppression(proteus_slab_t *slab) {
    proteus_causal_ctx_t ctx;
    TEST_ASSERT(proteus_causal_ctx_init(&ctx, slab) == PROTEUS_OK);

    int tainted_in = 7;
    int explicit_out = 0;
    int clean_out = 0;

    TEST_ASSERT(proteus_causal_mark_taint(
                    &ctx, &tainted_in, sizeof(tainted_in),
                    PROTEUS_TAINT_UNTRUSTED) == PROTEUS_OK);

    __proteus_taint_bind_ctx(&ctx);
    p5_implicit_flow_kernel(&tainted_in, &explicit_out, &clean_out);
    __proteus_taint_bind_ctx(NULL);

    TEST_ASSERT(explicit_out == 8);
    TEST_ASSERT(clean_out == 42);

    bool explicit_tainted = false;
    bool clean_tainted = true;
    TEST_ASSERT(proteus_causal_range_has_taint(
                    &ctx, &explicit_out, sizeof(explicit_out),
                    &explicit_tainted) == PROTEUS_OK);
    TEST_ASSERT(proteus_causal_range_has_taint(
                    &ctx, &clean_out, sizeof(clean_out),
                    &clean_tainted) == PROTEUS_OK);

    TEST_ASSERT(explicit_tainted);
    TEST_ASSERT(!clean_tainted);
    TEST_ASSERT(pkey1_is_sealed());

    TEST_ASSERT(proteus_causal_ctx_destroy(&ctx) == PROTEUS_OK);
    printf("[PASS] Test 3: Implicit-flow suppression & explicit data-flow\n");
}

/* =========================================================================
 * Test 4: CET-Guarded __proteus_sanitize() Gate & Provenance Log
 * ========================================================================= */

static void test_4_cet_sanitize_gate(proteus_slab_t *slab) {
    proteus_causal_ctx_t ctx;
    TEST_ASSERT(proteus_causal_ctx_init(&ctx, slab) == PROTEUS_OK);

    const uint8_t sql_san_id = 1U;
    const uint8_t cmd_san_id = 2U;
    TEST_ASSERT(proteus_causal_register_sanitizer(
                    &ctx, sql_san_id, "sql_escape", PROTEUS_SINK_SQL) ==
                PROTEUS_OK);
    TEST_ASSERT(proteus_causal_register_sanitizer(
                    &ctx, cmd_san_id, "cmd_quote", PROTEUS_SINK_CMD) ==
                PROTEUS_OK);

    char query[64] = "SELECT * FROM users WHERE id='1'";
    TEST_ASSERT(proteus_causal_mark_taint(
                    &ctx, query, sizeof(query), PROTEUS_TAINT_UNTRUSTED) ==
                PROTEUS_OK);

    /* Unsanitized buffer must be rejected at both SQL and CMD sinks. */
    TEST_ASSERT(proteus_causal_check_sink(
                    &ctx, query, sizeof(query), PROTEUS_SINK_SQL) ==
                PROTEUS_ERR_TAINTED);
    TEST_ASSERT(proteus_causal_check_sink(
                    &ctx, query, sizeof(query), PROTEUS_SINK_CMD) ==
                PROTEUS_ERR_TAINTED);

    /* Declassify via CET-guarded __proteus_sanitize() for SQL. */
    const uint64_t tl_id = 42ULL;
    const uint32_t var_id = 2U;
    TEST_ASSERT(__proteus_sanitize(
                    &ctx, query, sizeof(query), sql_san_id, tl_id, var_id) ==
                PROTEUS_OK);

    /* SQL sink now passes, but CMD sink still rejects mismatched SANITIZED_BY_ID. */
    TEST_ASSERT(proteus_causal_check_sink(
                    &ctx, query, sizeof(query), PROTEUS_SINK_SQL) ==
                PROTEUS_OK);
    TEST_ASSERT(proteus_causal_check_sink(
                    &ctx, query, sizeof(query), PROTEUS_SINK_CMD) ==
                PROTEUS_ERR_TAINTED);

    /* Provenance ring must record (timeline_id, sanitizer_id, variant_id). */
    TEST_ASSERT(ctx.provenance_seq == 1ULL);
    TEST_ASSERT(ctx.provenance[0].timeline_id == tl_id);
    TEST_ASSERT(ctx.provenance[0].sanitizer_id == sql_san_id);
    TEST_ASSERT(ctx.provenance[0].variant_id == var_id);
    TEST_ASSERT(ctx.provenance[0].addr == (uintptr_t)query);
    TEST_ASSERT(ctx.provenance[0].len == sizeof(query));

    /* Post-sanitization dirty overwrite must clear SANITIZED_BY_ID. */
    TEST_ASSERT(proteus_causal_propagate_set(
                    &ctx, query + 8U, 1U, PROTEUS_TAINT_UNTRUSTED) ==
                PROTEUS_OK);
    TEST_ASSERT(proteus_causal_check_sink(
                    &ctx, query, sizeof(query), PROTEUS_SINK_SQL) ==
                PROTEUS_ERR_TAINTED);
    TEST_ASSERT(pkey1_is_sealed());

    TEST_ASSERT(proteus_causal_ctx_destroy(&ctx) == PROTEUS_OK);
    printf("[PASS] Test 4: CET __proteus_sanitize() gate & provenance log\n");
}

/* =========================================================================
 * Test 5: Constant-Time SipHash-2-4 kernel_nonce MAC & Tamper Detection
 * ========================================================================= */

static void test_5_siphash_kernel_nonce_mac(proteus_slab_t *slab) {
    proteus_causal_ctx_t ctx;
    TEST_ASSERT(proteus_causal_ctx_init(&ctx, slab) == PROTEUS_OK);

    proteus_causal_mac_input_t input;
    memset(&input, 0, sizeof(input));
    input.kernel_nonce = 0xCAFEBABE12345678ULL;
    input.seq = 1ULL;
    input.syscall_id = 1U; /* SYS_write */
    input.arg_count = 3U;
    input.args[0] = 3ULL;
    input.args[1] = 0x7fff00001000ULL;
    input.args[2] = 64ULL;
    input.taint_bitmap = 0x000000000000000FULL;
    input.active_variant_id = 1U;

    uint64_t mac = 0ULL;
    TEST_ASSERT(proteus_causal_compute_mac(&ctx, &input, &mac) == PROTEUS_OK);
    TEST_ASSERT(mac != 0ULL);
    TEST_ASSERT(proteus_causal_verify_mac(&ctx, &input, mac) == PROTEUS_OK);

    /* 1-bit mutation in every bound field must fail verification. */
    proteus_causal_mac_input_t mutated = input;
    mutated.kernel_nonce ^= 1ULL;
    TEST_ASSERT(proteus_causal_verify_mac(&ctx, &mutated, mac) ==
                PROTEUS_ERR_TAINTED);

    mutated = input;
    mutated.seq ^= 1ULL;
    TEST_ASSERT(proteus_causal_verify_mac(&ctx, &mutated, mac) ==
                PROTEUS_ERR_TAINTED);

    mutated = input;
    mutated.syscall_id ^= 1U;
    TEST_ASSERT(proteus_causal_verify_mac(&ctx, &mutated, mac) ==
                PROTEUS_ERR_TAINTED);

    mutated = input;
    mutated.args[1] ^= 1ULL;
    TEST_ASSERT(proteus_causal_verify_mac(&ctx, &mutated, mac) ==
                PROTEUS_ERR_TAINTED);

    mutated = input;
    mutated.taint_bitmap ^= 1ULL;
    TEST_ASSERT(proteus_causal_verify_mac(&ctx, &mutated, mac) ==
                PROTEUS_ERR_TAINTED);

    mutated = input;
    mutated.active_variant_id ^= 1U;
    TEST_ASSERT(proteus_causal_verify_mac(&ctx, &mutated, mac) ==
                PROTEUS_ERR_TAINTED);

    TEST_ASSERT(proteus_causal_verify_mac(&ctx, &input, mac ^ 1ULL) ==
                PROTEUS_ERR_TAINTED);
    TEST_ASSERT(pkey1_is_sealed());

    TEST_ASSERT(proteus_causal_ctx_destroy(&ctx) == PROTEUS_OK);
    printf("[PASS] Test 5: SipHash-2-4 kernel_nonce MAC & 1-bit tamper rejection\n");
}

/* =========================================================================
 * Test 6: End-to-End Morphed + Tainted Pipeline in Forked CoW Timeline
 * ========================================================================= */

typedef struct p5_thread_arg {
    proteus_causal_ctx_t *ctx;
    uint32_t tid_idx;
} p5_thread_arg_t;

static void *p5_concurrent_worker(void *raw_arg) {
    p5_thread_arg_t *arg = (p5_thread_arg_t *)raw_arg;
    uint8_t local_src[32];
    uint8_t local_dst[32];
    memset(local_src, (int)(0x20U + arg->tid_idx), sizeof(local_src));
    memset(local_dst, 0, sizeof(local_dst));

    __proteus_taint_bind_ctx(arg->ctx);
    for (uint32_t iter = 0U; iter < 50U; ++iter) {
        TEST_ASSERT(proteus_causal_mark_taint(
                        arg->ctx, local_src, sizeof(local_src),
                        PROTEUS_TAINT_UNTRUSTED) == PROTEUS_OK);
        TEST_ASSERT(proteus_causal_propagate_copy(
                        arg->ctx, local_dst, local_src, sizeof(local_dst)) ==
                    PROTEUS_OK);
        TEST_ASSERT(__proteus_sanitize(
                        arg->ctx, local_dst, sizeof(local_dst), 1U,
                        (uint64_t)arg->tid_idx + 1ULL, iter & 3U) ==
                    PROTEUS_OK);
        TEST_ASSERT(proteus_causal_check_sink(
                        arg->ctx, local_dst, sizeof(local_dst),
                        PROTEUS_SINK_SQL) == PROTEUS_OK);

        proteus_causal_mac_input_t mac_in;
        memset(&mac_in, 0, sizeof(mac_in));
        mac_in.kernel_nonce = 0x9988776655443322ULL ^ arg->tid_idx;
        mac_in.seq = iter + 1ULL;
        mac_in.syscall_id = 1U;
        mac_in.arg_count = 1U;
        mac_in.args[0] = iter;
        mac_in.taint_bitmap = 0x1ULL;
        mac_in.active_variant_id = iter & 3U;

        uint64_t mac = 0ULL;
        TEST_ASSERT(proteus_causal_compute_mac(arg->ctx, &mac_in, &mac) ==
                    PROTEUS_OK);
        TEST_ASSERT(proteus_causal_verify_mac(arg->ctx, &mac_in, mac) ==
                    PROTEUS_OK);
    }
    __proteus_taint_bind_ctx(NULL);
    return NULL;
}

typedef uint32_t (*p5_pipeline_fn_t)(uint8_t *,
                                     const uint8_t *,
                                     size_t,
                                     uint32_t *);

static void test_6_morphed_timeline_integration(proteus_slab_t *slab) {
    proteus_causal_ctx_t ctx;
    TEST_ASSERT(proteus_causal_ctx_init(&ctx, slab) == PROTEUS_OK);

    proteus_timeline_mgr_t mgr;
    TEST_ASSERT(proteus_timeline_mgr_init(&mgr, slab) == PROTEUS_OK);

    proteus_morph_engine_t engine;
    TEST_ASSERT(proteus_morph_engine_init(&engine, 100U, false) == PROTEUS_OK);

    uint32_t target_fn_id = UINT32_MAX;
    const uint32_t reg_cnt = proteus_morph_registry_count();
    for (uint32_t i = 0U; i < reg_cnt; ++i) {
        const proteus_morph_desc_t *desc = proteus_morph_registry_get(i);
        if (desc != NULL && desc->fn_name != NULL &&
            strcmp(desc->fn_name, "p5_morphed_taint_pipeline") == 0) {
            target_fn_id = desc->fn_id;
            break;
        }
    }
    TEST_ASSERT(target_fn_id != UINT32_MAX);

    void *raw_dispatch = proteus_morph_dispatch(&engine, target_fn_id);
    TEST_ASSERT(raw_dispatch != NULL);
    p5_pipeline_fn_t dispatch_fn = (p5_pipeline_fn_t)raw_dispatch;

    proteus_timeline_t tl;
    TEST_ASSERT(proteus_timeline_fork(&mgr, &tl) == PROTEUS_OK);
    TEST_ASSERT(tl.state == PROTEUS_TL_SHADOW);

    uint8_t *canonical_page = (uint8_t *)mmap(
        NULL, PROTEUS_PAGE_SIZE, PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    TEST_ASSERT(canonical_page != MAP_FAILED);
    memset(canonical_page, 0x11, PROTEUS_PAGE_SIZE);

    uint8_t untrusted_in[64];
    uint8_t shadow_staging[64];
    for (size_t i = 0U; i < sizeof(untrusted_in); ++i) {
        untrusted_in[i] = (uint8_t)(i + 1U);
    }
    memset(shadow_staging, 0, sizeof(shadow_staging));
    TEST_ASSERT(proteus_causal_mark_taint(
                    &ctx, untrusted_in, sizeof(untrusted_in),
                    PROTEUS_TAINT_UNTRUSTED) == PROTEUS_OK);

    uint32_t acc_out = 0U;
    __proteus_taint_bind_ctx(&ctx);
    for (int iter = 0; iter < 50; ++iter) {
        uint32_t sum = dispatch_fn(
            shadow_staging, untrusted_in, sizeof(untrusted_in), &acc_out);
        TEST_ASSERT(sum == 2080U);
        if (iter == 10 || iter == 25) {
            (void)proteus_morph_rotate_now(&engine);
        }
    }
    __proteus_taint_bind_ctx(NULL);

    /* Verify taint propagated through PDG memcpy + ALU into shadow_staging & acc_out. */
    bool staging_tainted = false;
    bool acc_tainted = false;
    TEST_ASSERT(proteus_causal_range_has_taint(
                    &ctx, shadow_staging, sizeof(shadow_staging),
                    &staging_tainted) == PROTEUS_OK);
    TEST_ASSERT(proteus_causal_range_has_taint(
                    &ctx, &acc_out, sizeof(acc_out), &acc_tainted) ==
                PROTEUS_OK);
    TEST_ASSERT(staging_tainted);
    TEST_ASSERT(acc_tainted);

    /* Write into Shadow CoW page, detect unsanitized CMD sink, and evaporate. */
    TEST_ASSERT(proteus_timeline_cow_write(
                    &tl, canonical_page, shadow_staging,
                    sizeof(shadow_staging)) == PROTEUS_OK);
    TEST_ASSERT(proteus_causal_check_sink(
                    &ctx, shadow_staging, sizeof(shadow_staging),
                    PROTEUS_SINK_CMD) == PROTEUS_ERR_TAINTED);

    TEST_ASSERT(proteus_timeline_evaporate(&tl) == PROTEUS_OK);
    TEST_ASSERT(tl.state == PROTEUS_TL_EVAPORATED);
    TEST_ASSERT(canonical_page[0] == 0x11U);
    TEST_ASSERT(pkey1_is_sealed());

    (void)munmap(canonical_page, PROTEUS_PAGE_SIZE);
    TEST_ASSERT(proteus_morph_engine_destroy(&engine) == PROTEUS_OK);
    TEST_ASSERT(proteus_timeline_mgr_destroy(&mgr) == PROTEUS_OK);

    /* Multi-threaded concurrent mark/propagate/sanitize/MAC stress. */
    TEST_ASSERT(proteus_causal_register_sanitizer(
                    &ctx, 1U, "mt_sql", PROTEUS_SINK_SQL) == PROTEUS_OK);
    pthread_t workers[4];
    p5_thread_arg_t wargs[4];
    for (uint32_t t = 0U; t < 4U; ++t) {
        wargs[t].ctx = &ctx;
        wargs[t].tid_idx = t;
        TEST_ASSERT(pthread_create(&workers[t], NULL, p5_concurrent_worker,
                                   &wargs[t]) == 0);
    }
    for (uint32_t t = 0U; t < 4U; ++t) {
        TEST_ASSERT(pthread_join(workers[t], NULL) == 0);
    }

    TEST_ASSERT(proteus_causal_ctx_destroy(&ctx) == PROTEUS_OK);
    printf("[PASS] Test 6: Morphed+tainted pipeline in forked CoW timeline\n");
}

/* =========================================================================
 * Test 7: Publication Telemetry Benchmark (CLOCK_MONOTONIC_RAW)
 * ========================================================================= */

typedef struct p5_stats {
    double p50;
    double p95;
    double p99;
    double mean;
    double stddev;
} p5_stats_t;

static uint64_t p5_now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC_RAW, &ts);
    return ((uint64_t)ts.tv_sec * 1000000000ULL) + (uint64_t)ts.tv_nsec;
}

static int p5_cmp_u64(const void *a, const void *b) {
    const uint64_t va = *(const uint64_t *)a;
    const uint64_t vb = *(const uint64_t *)b;
    return (va > vb) - (va < vb);
}

static double p5_sqrt(double x) {
    if (x <= 0.0) {
        return 0.0;
    }
    double r = x;
    for (int i = 0; i < 32; ++i) {
        r = 0.5 * (r + (x / r));
    }
    return r;
}

static p5_stats_t p5_compute_stats(uint64_t *samples, size_t n) {
    qsort(samples, n, sizeof(uint64_t), p5_cmp_u64);
    double sum = 0.0;
    for (size_t i = 0U; i < n; ++i) {
        sum += (double)samples[i];
    }
    double mean = sum / (double)n;

    double var_sum = 0.0;
    for (size_t i = 0U; i < n; ++i) {
        double d = (double)samples[i] - mean;
        var_sum += d * d;
    }
    p5_stats_t s;
    s.p50 = (double)samples[(n * 50U) / 100U];
    s.p95 = (double)samples[(n * 95U) / 100U];
    s.p99 = (double)samples[(n * 99U) / 100U];
    s.mean = mean;
    s.stddev = p5_sqrt(var_sum / (double)n);
    return s;
}

__attribute__((noinline))
static uint64_t p5_native_throughput_kernel(uint8_t *dst,
                                            const uint8_t *src,
                                            size_t len) {
    memcpy(dst, src, len);
    uint64_t acc = 0ULL;
    for (size_t i = 0U; i < len; i += 64U) {
        acc += (uint64_t)dst[i];
    }
    return acc;
}

PROTEUS_TAINT_ATTR __attribute__((noinline))
static uint64_t p5_taint_throughput_kernel(uint8_t *dst,
                                           const uint8_t *src,
                                           size_t len) {
    memcpy(dst, src, len);
    uint64_t acc = 0ULL;
    for (size_t i = 0U; i < len; i += 64U) {
        acc += (uint64_t)dst[i];
    }
    return acc;
}

static void test_7_publication_telemetry(proteus_slab_t *slab) {
    enum { N_SAMPLES = 200 };
    uint64_t s_mark[N_SAMPLES];
    uint64_t s_pdg_4k[N_SAMPLES];
    uint64_t s_byte_4k[N_SAMPLES];
    uint64_t s_san[N_SAMPLES];
    uint64_t s_mac[N_SAMPLES];
    uint64_t s_sink[N_SAMPLES];

    proteus_causal_ctx_t ctx;
    TEST_ASSERT(proteus_causal_ctx_init(&ctx, slab) == PROTEUS_OK);
    TEST_ASSERT(proteus_causal_register_sanitizer(
                    &ctx, 1U, "bench_san", PROTEUS_SINK_SQL) == PROTEUS_OK);

    uint8_t *src4k = (uint8_t *)mmap(
        NULL, PROTEUS_PAGE_SIZE, PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    uint8_t *dst4k = (uint8_t *)mmap(
        NULL, PROTEUS_PAGE_SIZE, PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    TEST_ASSERT(src4k != MAP_FAILED && dst4k != MAP_FAILED);
    memset(src4k, 0x5A, PROTEUS_PAGE_SIZE);
    memset(dst4k, 0, PROTEUS_PAGE_SIZE);

    TEST_ASSERT(proteus_causal_mark_taint(
                    &ctx, src4k, PROTEUS_PAGE_SIZE, PROTEUS_TAINT_UNTRUSTED) ==
                PROTEUS_OK);
    TEST_ASSERT(proteus_causal_mark_taint(
                    &ctx, dst4k, PROTEUS_PAGE_SIZE, PROTEUS_TAINT_NONE) ==
                PROTEUS_OK);

    proteus_causal_mac_input_t mac_in;
    memset(&mac_in, 0, sizeof(mac_in));
    mac_in.kernel_nonce = 0x1122334455667788ULL;
    mac_in.syscall_id = 1U;
    mac_in.arg_count = 3U;
    mac_in.args[0] = 3ULL;
    mac_in.args[1] = (uint64_t)(uintptr_t)dst4k;
    mac_in.args[2] = PROTEUS_PAGE_SIZE;
    mac_in.taint_bitmap = 0x1ULL;
    mac_in.active_variant_id = 0U;

    for (size_t i = 0U; i < N_SAMPLES; ++i) {
        uint64_t t0 = p5_now_ns();
        TEST_ASSERT(proteus_causal_mark_taint(
                        &ctx, dst4k, 64U, PROTEUS_TAINT_UNTRUSTED) ==
                    PROTEUS_OK);
        s_mark[i] = p5_now_ns() - t0;

        t0 = p5_now_ns();
        TEST_ASSERT(proteus_causal_propagate_copy(
                        &ctx, dst4k, src4k, PROTEUS_PAGE_SIZE) == PROTEUS_OK);
        s_pdg_4k[i] = p5_now_ns() - t0;

        t0 = p5_now_ns();
        for (size_t b = 0U; b < PROTEUS_PAGE_SIZE; ++b) {
            TEST_ASSERT(proteus_causal_propagate_copy(
                            &ctx, dst4k + b, src4k + b, 1U) == PROTEUS_OK);
        }
        s_byte_4k[i] = p5_now_ns() - t0;

        t0 = p5_now_ns();
        TEST_ASSERT(__proteus_sanitize(&ctx, dst4k, 64U, 1U, 1ULL, 0U) ==
                    PROTEUS_OK);
        s_san[i] = p5_now_ns() - t0;

        uint64_t mac_out = 0ULL;
        mac_in.seq = (uint64_t)(i + 1U);
        t0 = p5_now_ns();
        TEST_ASSERT(proteus_causal_compute_mac(&ctx, &mac_in, &mac_out) ==
                    PROTEUS_OK);
        s_mac[i] = p5_now_ns() - t0;

        t0 = p5_now_ns();
        TEST_ASSERT(proteus_causal_check_sink(
                        &ctx, dst4k, 64U, PROTEUS_SINK_SQL) == PROTEUS_OK);
        s_sink[i] = p5_now_ns() - t0;
    }

    /* Native vs. compiler-instrumented throughput (unbound & bound). */
    const size_t tp_iters = 20000U;
    volatile uint64_t sink_val = 0ULL;
    uint64_t t_nat0 = p5_now_ns();
    for (size_t i = 0U; i < tp_iters; ++i) {
        sink_val += p5_native_throughput_kernel(dst4k, src4k, PROTEUS_PAGE_SIZE);
    }
    uint64_t nat_ns = p5_now_ns() - t_nat0;

    __proteus_taint_bind_ctx(&ctx);
    uint64_t t_ins0 = p5_now_ns();
    for (size_t i = 0U; i < tp_iters; ++i) {
        sink_val += p5_taint_throughput_kernel(dst4k, src4k, PROTEUS_PAGE_SIZE);
    }
    uint64_t ins_ns = p5_now_ns() - t_ins0;
    __proteus_taint_bind_ctx(NULL);
    (void)sink_val;

    const p5_stats_t st_mark = p5_compute_stats(s_mark, N_SAMPLES);
    const p5_stats_t st_pdg = p5_compute_stats(s_pdg_4k, N_SAMPLES);
    const p5_stats_t st_byte = p5_compute_stats(s_byte_4k, N_SAMPLES);
    const p5_stats_t st_san = p5_compute_stats(s_san, N_SAMPLES);
    const p5_stats_t st_mac = p5_compute_stats(s_mac, N_SAMPLES);
    const p5_stats_t st_sink = p5_compute_stats(s_sink, N_SAMPLES);

    const double pdg_speedup_x =
        (st_pdg.p50 > 0.0) ? (st_byte.p50 / st_pdg.p50) : 0.0;
    const double total_mb =
        ((double)tp_iters * (double)PROTEUS_PAGE_SIZE) / (1024.0 * 1024.0);
    const double nat_mb_s =
        (nat_ns > 0ULL) ? (total_mb / ((double)nat_ns / 1e9)) : 0.0;
    const double ins_mb_s =
        (ins_ns > 0ULL) ? (total_mb / ((double)ins_ns / 1e9)) : 0.0;
    const double overhead_pct =
        (nat_ns > 0ULL) ? (((double)ins_ns - (double)nat_ns) / (double)nat_ns) * 100.0 : 0.0;

    printf(
        "[TELEMETRY] {\"taint_mark_ns\":{\"p50\":%.1f,\"p95\":%.1f,\"p99\":%.1f,\"mean\":%.1f,\"stddev\":%.1f},"
        "\"pdg_memcpy_4k_ns\":{\"p50\":%.1f,\"p95\":%.1f,\"p99\":%.1f,\"mean\":%.1f,\"stddev\":%.1f},"
        "\"bytewise_copy_4k_ns\":{\"p50\":%.1f,\"p95\":%.1f,\"p99\":%.1f},"
        "\"pdg_speedup_x\":%.2f,"
        "\"sanitize_gate_ns\":{\"p50\":%.1f,\"p95\":%.1f,\"p99\":%.1f},"
        "\"siphash_mac_ns\":{\"p50\":%.1f,\"p95\":%.1f,\"p99\":%.1f},"
        "\"sink_check_ns\":{\"p50\":%.1f,\"p95\":%.1f,\"p99\":%.1f},"
        "\"native_mb_s\":%.2f,\"instrumented_mb_s\":%.2f,\"overhead_pct\":%.2f}\n",
        st_mark.p50, st_mark.p95, st_mark.p99, st_mark.mean, st_mark.stddev,
        st_pdg.p50, st_pdg.p95, st_pdg.p99, st_pdg.mean, st_pdg.stddev,
        st_byte.p50, st_byte.p95, st_byte.p99,
        pdg_speedup_x,
        st_san.p50, st_san.p95, st_san.p99,
        st_mac.p50, st_mac.p95, st_mac.p99,
        st_sink.p50, st_sink.p95, st_sink.p99,
        nat_mb_s, ins_mb_s, overhead_pct);

    (void)munmap(src4k, PROTEUS_PAGE_SIZE);
    (void)munmap(dst4k, PROTEUS_PAGE_SIZE);
    TEST_ASSERT(proteus_causal_ctx_destroy(&ctx) == PROTEUS_OK);
    printf("[PASS] Test 7: Phase 5 Causalis publication telemetry\n");
}

PROTEUS_TAINT_ATTR PROTEUS_MORPH_ATTR __attribute__((noinline))
static uint64_t p5_atomic_taint_kernel(uint64_t *slot, uint64_t *out_old, uint64_t new_val) {
    uint64_t old_v = __atomic_fetch_add(slot, 1ULL, __ATOMIC_SEQ_CST);
    *out_old = old_v;
    uint64_t expected = old_v + 1ULL;
    (void)__atomic_compare_exchange_n(
        slot, &expected, new_val, false, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
    return old_v;
}

static void test_8_atomic_and_provenance_wrap_regression(proteus_slab_t *slab) {
    TEST_ASSERT(proteus_slab_wipe_all(slab) == PROTEUS_OK);
    proteus_causal_ctx_t ctx;
    TEST_ASSERT(proteus_causal_ctx_init(&ctx, slab) == PROTEUS_OK);
    TEST_ASSERT(proteus_causal_register_sanitizer(
                    &ctx, 1U, "sql_esc", PROTEUS_SINK_SQL) == PROTEUS_OK);

    uint64_t atomic_slot = 10ULL;
    uint64_t out_old = 0ULL;
    uint64_t clean_val = 99ULL;
    TEST_ASSERT(proteus_causal_mark_taint(
                    &ctx, &atomic_slot, sizeof(atomic_slot), PROTEUS_TAINT_UNTRUSTED) ==
                PROTEUS_OK);

    __proteus_taint_bind_ctx(&ctx);
    (void)p5_atomic_taint_kernel(&atomic_slot, &out_old, clean_val);
    __proteus_taint_bind_ctx(NULL);

    uint8_t old_tag = 0U;
    uint8_t slot_tag = 0U;
    TEST_ASSERT(proteus_causal_get_taint(&ctx, &out_old, &old_tag) ==
                PROTEUS_OK);
    TEST_ASSERT((old_tag & PROTEUS_TAINT_UNTRUSTED) != 0U);
    TEST_ASSERT(proteus_causal_get_taint(&ctx, &atomic_slot, &slot_tag) ==
                PROTEUS_OK);
    TEST_ASSERT((slot_tag & PROTEUS_TAINT_UNTRUSTED) != 0U);

    /* Provenance ring wrap-around stress (> PROTEUS_TAINT_PROVENANCE_CAP = 256). */
    char ring_buf[64] = "SELECT 1";
    for (uint32_t i = 0U; i < PROTEUS_TAINT_PROVENANCE_CAP + 32U; ++i) {
        TEST_ASSERT(proteus_causal_mark_taint(
                        &ctx, ring_buf, sizeof(ring_buf), PROTEUS_TAINT_UNTRUSTED) ==
                    PROTEUS_OK);
        TEST_ASSERT(__proteus_sanitize(
                        &ctx, ring_buf, sizeof(ring_buf), 1U, (uint64_t)i, 0U) ==
                    PROTEUS_OK);
    }
    TEST_ASSERT(ctx.provenance_seq == (uint64_t)(PROTEUS_TAINT_PROVENANCE_CAP + 32U));
    TEST_ASSERT(ctx.provenance_head == 32U);
    TEST_ASSERT(proteus_causal_check_sink(
                    &ctx, ring_buf, sizeof(ring_buf), PROTEUS_SINK_SQL) == PROTEUS_OK);

    TEST_ASSERT(proteus_causal_ctx_destroy(&ctx) == PROTEUS_OK);
    printf("[PASS] Test 8: AtomicRMW/CmpXchg taint + provenance wrap regression\n");
}

typedef uint8_t p5_v16u8_t __attribute__((vector_size(16)));

PROTEUS_TAINT_ATTR PROTEUS_MORPH_ATTR __attribute__((noinline))
static uint8_t p5_simd_vector_kernel(const uint8_t *taint_ptr, uint8_t *dst16) {
    p5_v16u8_t vec = {0};
    vec[15] = *taint_ptr;
    *(p5_v16u8_t *)dst16 = vec;
    return vec[15];
}

static void test_9_simd_vector_taint_regression(proteus_slab_t *slab) {
    TEST_ASSERT(proteus_slab_wipe_all(slab) == PROTEUS_OK);
    proteus_causal_ctx_t ctx;
    TEST_ASSERT(proteus_causal_ctx_init(&ctx, slab) == PROTEUS_OK);

    uint8_t taint_src = 0x41U;
    uint8_t dst16[16] __attribute__((aligned(16))) = {0};
    TEST_ASSERT(proteus_causal_mark_taint(
                    &ctx, &taint_src, sizeof(taint_src), PROTEUS_TAINT_UNTRUSTED) ==
                PROTEUS_OK);

    __proteus_taint_bind_ctx(&ctx);
    uint8_t ret = p5_simd_vector_kernel(&taint_src, dst16);
    __proteus_taint_bind_ctx(NULL);
    TEST_ASSERT(ret == 0x41U);

    uint8_t tag15 = 0U;
    TEST_ASSERT(proteus_causal_get_taint(&ctx, &dst16[15], &tag15) == PROTEUS_OK);
    TEST_ASSERT((tag15 & PROTEUS_TAINT_UNTRUSTED) != 0U);

    TEST_ASSERT(proteus_causal_ctx_destroy(&ctx) == PROTEUS_OK);
    printf("[PASS] Test 9: SIMD InsertElement/ExtractElement vector taint regression\n");
}

int main(void) {
    int pkey = -1;
    TEST_ASSERT(proteus_pkey1_acquire(&pkey) == PROTEUS_OK);
    TEST_ASSERT(pkey == PROTEUS_PKEY_SHADOW);

    proteus_slab_t slab;
    TEST_ASSERT(proteus_slab_init(&slab, 64U, pkey) == PROTEUS_OK);

    test_1_byte_taint_multipage(&slab);
    test_2_pdg_bulk_propagation(&slab);
    test_3_implicit_flow_suppression(&slab);
    test_4_cet_sanitize_gate(&slab);
    test_5_siphash_kernel_nonce_mac(&slab);
    test_6_morphed_timeline_integration(&slab);
    test_7_publication_telemetry(&slab);
    test_8_atomic_and_provenance_wrap_regression(&slab);
    test_9_simd_vector_taint_regression(&slab);

    proteus_slab_destroy(&slab);
    printf("[PASS] ALL 9 PHASE 5 TESTS PASSED\n");
    return 0;
}
