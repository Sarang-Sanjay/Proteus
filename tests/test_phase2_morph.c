/**
 * @file test_phase2_morph.c
 * @brief Phase 2 verification suite for ProteusPass (LLVM 18 4-variant cloning,
 *        .init_array registration, speculative pointer masking, and checkpoints).
 */

#include "proteus/compiler_rt.h"
#include "proteus/pkru_cet.h"
#include "proteus/proteus_abi.h"
#include "proteus/trace.h"

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define PROTEUS_ASSERT(cond, msg)                                              \
    do {                                                                       \
        if (!(cond)) {                                                         \
            fprintf(stderr, "[FAIL] %s:%d: %s (%s)\n",                         \
                    __FILE__, __LINE__, (msg), #cond);                         \
            exit(EXIT_FAILURE);                                                \
        }                                                                      \
    } while (0)

PROTEUS_MORPH_ATTR __attribute__((noinline))
static uint64_t morph_scalar_mix(uint64_t a, uint64_t b) {
    const uint64_t x = a * 0x9E3779B97F4A7C15ULL;
    const uint64_t y = b + 0xBF58476D1CE4E5B9ULL;
    return (x ^ (y >> 13U)) + (a ^ b);
}

PROTEUS_MORPH_ATTR __attribute__((noinline))
static uint64_t morph_buffer_checksum(const uint8_t *buf, size_t len) {
    uint64_t hash = 14695981039346656037ULL;
    for (size_t i = 0U; i < len; ++i) {
        hash ^= (uint64_t)buf[i];
        hash *= 1099511628211ULL;
    }
    return hash;
}

PROTEUS_MORPH_ATTR __attribute__((noinline))
static uint64_t morph_ptr_load_add(const uint64_t *ptr, uint64_t delta) {
    return (*ptr) + delta;
}

PROTEUS_MORPH_ATTR __attribute__((noinline))
static uint64_t morph_store_and_many_args(uint64_t *out_buf,
                                          int a1, int a2, int a3, int a4,
                                          int a5, int a6, int a7, int a8,
                                          double scale) {
    const uint64_t sum = (uint64_t)(a1 + a2 + a3 + a4 + a5 + a6 + a7 + a8);
    *out_buf = sum + (uint64_t)scale;
    return *out_buf;
}

PROTEUS_MORPH_ATTR __attribute__((noinline))
static uint64_t morph_select_and_atomic_mask(uint64_t *untrusted,
                                             int use_untrusted,
                                             uint64_t *atomic_cnt) {
    uint64_t local_fallback = 77ULL;
    const uint64_t *selected = use_untrusted ? untrusted : &local_fallback;
    const uint64_t val = *selected;
    (void)__atomic_fetch_add(atomic_cnt, 1ULL, __ATOMIC_RELAXED);
    return val;
}

static const proteus_morph_desc_t *find_desc_by_name(const char *name) {
    const uint32_t count = proteus_morph_registry_count();
    for (uint32_t i = 0U; i < count; ++i) {
        const proteus_morph_desc_t *desc = proteus_morph_registry_get(i);
        if (desc != NULL && desc->fn_name != NULL &&
            strcmp(desc->fn_name, name) == 0) {
            return desc;
        }
    }
    return NULL;
}

static void test_1_variant_registration(void) {
    const uint32_t count = proteus_morph_registry_count();
    PROTEUS_ASSERT(count >= 3U, "expected >= 3 morphed descriptors");

    const char *names[3] = {
        "morph_scalar_mix",
        "morph_buffer_checksum",
        "morph_ptr_load_add"
    };
    const uint32_t expected_shifts[PROTEUS_MAX_VARIANTS] = {0U, 16U, 32U, 64U};

    for (size_t i = 0U; i < 3U; ++i) {
        const proteus_morph_desc_t *desc = find_desc_by_name(names[i]);
        PROTEUS_ASSERT(desc != NULL, "morphed descriptor missing from registry");
        PROTEUS_ASSERT(desc->original_fn != NULL, "original_fn is NULL");
        PROTEUS_ASSERT(desc->checkpoint_count >= 1U, "checkpoint_count < 1");

        for (uint32_t v = 0U; v < PROTEUS_MAX_VARIANTS; ++v) {
            PROTEUS_ASSERT(desc->slot.variants[v] != NULL, "variant ptr is NULL");
            PROTEUS_ASSERT(desc->slot.stack_shift_bytes[v] == expected_shifts[v],
                           "unexpected stack shift metadata");
        }
        PROTEUS_TRACE(proteus_rdpkru(), desc->slot.active_variant, 0ULL, 0U,
                      "Test 1 PASS: fn=%s fn_id=%u cps=%u",
                      desc->fn_name, desc->fn_id, desc->checkpoint_count);
    }

    const proteus_morph_desc_t *ck_desc = find_desc_by_name("morph_buffer_checksum");
    PROTEUS_ASSERT(ck_desc != NULL && ck_desc->checkpoint_count >= 2U,
                   "expected entry + loop backedge checkpoints");
}

static void test_2_functional_equivalence(void) {
    typedef uint64_t (*scalar_fn_t)(uint64_t, uint64_t);
    typedef uint64_t (*checksum_fn_t)(const uint8_t *, size_t);
    typedef uint64_t (*ptr_add_fn_t)(const uint64_t *, uint64_t);

    const proteus_morph_desc_t *d_scalar = find_desc_by_name("morph_scalar_mix");
    const proteus_morph_desc_t *d_cksum = find_desc_by_name("morph_buffer_checksum");
    const proteus_morph_desc_t *d_ptr = find_desc_by_name("morph_ptr_load_add");
    PROTEUS_ASSERT(d_scalar != NULL && d_cksum != NULL && d_ptr != NULL,
                   "descriptors missing");

    const uint64_t ref_scalar = morph_scalar_mix(0x123456789ABCDEF0ULL, 42ULL);
    const uint8_t sample_buf[8] = {'P', 'R', 'O', 'T', 'E', 'U', 'S', '2'};
    const uint64_t ref_cksum = morph_buffer_checksum(sample_buf, sizeof(sample_buf));
    const uint64_t target_val = 0xCAFEBABEDEADBEEFULL;
    const uint64_t ref_ptr = morph_ptr_load_add(&target_val, 0x100ULL);

    for (uint32_t v = 0U; v < PROTEUS_MAX_VARIANTS; ++v) {
        scalar_fn_t fn_s = NULL;
        checksum_fn_t fn_c = NULL;
        ptr_add_fn_t fn_p = NULL;
        memcpy(&fn_s, &d_scalar->slot.variants[v], sizeof(fn_s));
        memcpy(&fn_c, &d_cksum->slot.variants[v], sizeof(fn_c));
        memcpy(&fn_p, &d_ptr->slot.variants[v], sizeof(fn_p));

        PROTEUS_ASSERT(fn_s(0x123456789ABCDEF0ULL, 42ULL) == ref_scalar,
                       "scalar variant mismatch");
        PROTEUS_ASSERT(fn_c(sample_buf, sizeof(sample_buf)) == ref_cksum,
                       "checksum variant mismatch");
        PROTEUS_ASSERT(fn_p(&target_val, 0x100ULL) == ref_ptr,
                       "ptr_load_add variant mismatch");
    }

    PROTEUS_TRACE(proteus_rdpkru(), 0U, 0ULL, 0U,
                  "Test 2 PASS: all 4 variants functionally equivalent");
}

static void test_3_distinct_addresses_and_endbr64(void) {
    const uint8_t endbr64_bytes[4] = {0xF3U, 0x0FU, 0x1EU, 0xFAU};
    const char *names[3] = {
        "morph_scalar_mix",
        "morph_buffer_checksum",
        "morph_ptr_load_add"
    };

    for (size_t i = 0U; i < 3U; ++i) {
        const proteus_morph_desc_t *desc = find_desc_by_name(names[i]);
        PROTEUS_ASSERT(desc != NULL, "descriptor missing");

        for (uint32_t a = 0U; a < PROTEUS_MAX_VARIANTS; ++a) {
            PROTEUS_ASSERT(desc->slot.variants[a] != desc->original_fn,
                           "variant aliases original_fn");

            uint8_t prologue[4] = {0U, 0U, 0U, 0U};
            memcpy(prologue, desc->slot.variants[a], sizeof(prologue));
            PROTEUS_ASSERT(memcmp(prologue, endbr64_bytes, sizeof(endbr64_bytes)) == 0,
                           "variant missing ENDBR64 landing pad");

            for (uint32_t b = a + 1U; b < PROTEUS_MAX_VARIANTS; ++b) {
                PROTEUS_ASSERT(desc->slot.variants[a] != desc->slot.variants[b],
                               "duplicate variant code address");
                PROTEUS_ASSERT(desc->slot.reg_mask[a] != desc->slot.reg_mask[b],
                               "duplicate variant reg_mask");
            }
        }
    }

    PROTEUS_TRACE(proteus_rdpkru(), 0U, 0ULL, 0U,
                  "Test 3 PASS: distinct variant addresses + ENDBR64 verified");
}

static void test_4_reentrancy_checkpoints(void) {
    typedef uint64_t (*scalar_fn_t)(uint64_t, uint64_t);
    typedef uint64_t (*checksum_fn_t)(const uint8_t *, size_t);

    const proteus_morph_desc_t *d_scalar = find_desc_by_name("morph_scalar_mix");
    const proteus_morph_desc_t *d_cksum = find_desc_by_name("morph_buffer_checksum");
    PROTEUS_ASSERT(d_scalar != NULL && d_cksum != NULL, "descriptors missing");

    const uint64_t before_scalar = proteus_morph_checkpoint_hits(d_scalar->fn_id);
    const uint64_t before_cksum = proteus_morph_checkpoint_hits(d_cksum->fn_id);
    const uint64_t before_total = proteus_morph_checkpoint_hits(UINT32_MAX);

    scalar_fn_t fn_s2 = NULL;
    checksum_fn_t fn_c3 = NULL;
    memcpy(&fn_s2, &d_scalar->slot.variants[2], sizeof(fn_s2));
    memcpy(&fn_c3, &d_cksum->slot.variants[3], sizeof(fn_c3));

    (void)fn_s2(7ULL, 11ULL);
    const uint8_t buf[8] = {1U, 2U, 3U, 4U, 5U, 6U, 7U, 8U};
    (void)fn_c3(buf, sizeof(buf));

    const uint64_t after_scalar = proteus_morph_checkpoint_hits(d_scalar->fn_id);
    const uint64_t after_cksum = proteus_morph_checkpoint_hits(d_cksum->fn_id);
    const uint64_t after_total = proteus_morph_checkpoint_hits(UINT32_MAX);

    PROTEUS_ASSERT(after_scalar == before_scalar + 1ULL,
                   "scalar checkpoint did not increment by 1");
    PROTEUS_ASSERT(after_cksum >= before_cksum + 8ULL,
                   "checksum loop backedge checkpoints did not increment");
    PROTEUS_ASSERT(after_total > before_total,
                   "global checkpoint total did not increment");

    PROTEUS_TRACE(proteus_rdpkru(), 0U, 0ULL, 0U,
                  "Test 4 PASS: checkpoints scalar=+%llu cksum=+%llu",
                  (unsigned long long)(after_scalar - before_scalar),
                  (unsigned long long)(after_cksum - before_cksum));
}

static void test_5_store_mask_and_many_args(void) {
    typedef uint64_t (*many_fn_t)(uint64_t *, int, int, int, int,
                                  int, int, int, int, double);
    const proteus_morph_desc_t *desc = find_desc_by_name("morph_store_and_many_args");
    uint64_t orig_out = 0ULL;
    const uint64_t expected = morph_store_and_many_args(&orig_out, 1, 2, 3, 4, 5, 6, 7, 8, 10.0);
    PROTEUS_ASSERT(desc != NULL, "morph_store_and_many_args descriptor missing");
    PROTEUS_ASSERT(expected == 46ULL && orig_out == 46ULL,
                   "Original morph_store_and_many_args output mismatch");

    for (uint32_t v = 0U; v < PROTEUS_MAX_VARIANTS; ++v) {
        many_fn_t fn = NULL;
        uint64_t out_val = 0ULL;
        memcpy(&fn, &desc->slot.variants[v], sizeof(fn));
        const uint64_t ret = fn(&out_val, 1, 2, 3, 4, 5, 6, 7, 8, 10.0);
        PROTEUS_ASSERT(ret == expected && out_val == orig_out,
                       "StoreInst + >6 stack args + double mismatch across variants");
    }

    PROTEUS_TRACE(proteus_rdpkru(), 0U, 0ULL, 0U,
                  "Test 5 PASS: StoreInst masking & >6 stack/SSE args verified (fn_id=0x%08x)",
                  desc->fn_id);
}

static void test_6_phi_select_and_atomic_mask(void) {
    typedef uint64_t (*sel_fn_t)(uint64_t *, int, uint64_t *);
    const proteus_morph_desc_t *desc = find_desc_by_name("morph_select_and_atomic_mask");
    uint64_t external_val = 123ULL;
    uint64_t atomic_cnt = 0ULL;
    PROTEUS_ASSERT(desc != NULL, "morph_select_and_atomic_mask descriptor missing");

    PROTEUS_ASSERT(morph_select_and_atomic_mask(&external_val, 0, &atomic_cnt) == 77ULL,
                   "Original local select path mismatch");
    PROTEUS_ASSERT(morph_select_and_atomic_mask(&external_val, 1, &atomic_cnt) == 123ULL,
                   "Original untrusted select path mismatch");
    PROTEUS_ASSERT(atomic_cnt == 2ULL, "Original atomic_cnt must equal 2");

    for (uint32_t v = 0U; v < PROTEUS_MAX_VARIANTS; ++v) {
        sel_fn_t fn = NULL;
        memcpy(&fn, &desc->slot.variants[v], sizeof(fn));
        PROTEUS_ASSERT(fn(&external_val, 0, &atomic_cnt) == 77ULL,
                       "Variant local select path mismatch");
        PROTEUS_ASSERT(fn(&external_val, 1, &atomic_cnt) == 123ULL,
                       "Variant untrusted select path mismatch");
    }
    PROTEUS_ASSERT(atomic_cnt == 10ULL, "All 4 variants must increment atomic_cnt");

    PROTEUS_TRACE(proteus_rdpkru(), 0U, 0ULL, 0U,
                  "Test 6 PASS: Select/PHI & AtomicRMW masking verified (atomic_cnt=%llu)",
                  (unsigned long long)atomic_cnt);
}

int main(void) {
    test_1_variant_registration();
    test_2_functional_equivalence();
    test_3_distinct_addresses_and_endbr64();
    test_4_reentrancy_checkpoints();
    test_5_store_mask_and_many_args();
    test_6_phi_select_and_atomic_mask();
    printf("ALL 6 PHASE 2 TESTS PASSED\n");
    return EXIT_SUCCESS;
}
