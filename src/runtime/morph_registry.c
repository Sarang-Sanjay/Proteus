/**
 * @file morph_registry.c
 * @brief Thread-safe runtime registry for ProteusPass-emitted polymorphic
 *        function descriptors and re-entrancy checkpoint counters.
 */

#include "proteus/compiler_rt.h"
#include "proteus/pkru_cet.h"
#include "proteus/trace.h"

#include <pthread.h>
#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>

static pthread_mutex_t g_registry_lock = PTHREAD_MUTEX_INITIALIZER;
static const proteus_morph_desc_t *g_registry[PROTEUS_MORPH_REGISTRY_MAX];
static uint32_t g_registry_count = 0U;

static _Atomic uint32_t g_checkpoint_fn_ids[PROTEUS_MORPH_REGISTRY_MAX];
static _Atomic uint64_t g_checkpoint_hits[PROTEUS_MORPH_REGISTRY_MAX];
static _Atomic uint32_t g_checkpoint_slot_count = 0U;
static _Atomic uint64_t g_checkpoint_total = 0ULL;

void __proteus_register_morph_desc(const proteus_morph_desc_t *desc) {
    if (desc == NULL) {
        return;
    }

    pthread_mutex_lock(&g_registry_lock);

    for (uint32_t i = 0U; i < g_registry_count; ++i) {
        if (g_registry[i] == desc ||
            (desc->original_fn != NULL &&
             g_registry[i]->original_fn == desc->original_fn)) {
            pthread_mutex_unlock(&g_registry_lock);
            return;
        }
    }

    if (g_registry_count < PROTEUS_MORPH_REGISTRY_MAX) {
        const uint32_t idx = g_registry_count;
        g_registry[idx] = desc;
        atomic_store_explicit(&g_checkpoint_fn_ids[idx], desc->fn_id, memory_order_relaxed);
        atomic_store_explicit(&g_checkpoint_hits[idx], 0ULL, memory_order_relaxed);
        ++g_registry_count;
        atomic_store_explicit(&g_checkpoint_slot_count, g_registry_count, memory_order_release);

        PROTEUS_TRACE(proteus_rdpkru(), desc->slot.active_variant, 0ULL, 0U,
                      "morph_reg: fn_id=0x%08x name=%s cps=%u",
                      desc->fn_id,
                      desc->fn_name != NULL ? desc->fn_name : "<null>",
                      desc->checkpoint_count);
    }

    pthread_mutex_unlock(&g_registry_lock);
}

void __proteus_reentrancy_checkpoint(uint32_t fn_id, uint32_t checkpoint_id) {
    const uint32_t count =
        atomic_load_explicit(&g_checkpoint_slot_count, memory_order_acquire);

    (void)checkpoint_id;
    atomic_fetch_add_explicit(&g_checkpoint_total, 1ULL, memory_order_relaxed);

    for (uint32_t i = 0U; i < count; ++i) {
        if (atomic_load_explicit(&g_checkpoint_fn_ids[i], memory_order_relaxed) == fn_id) {
            atomic_fetch_add_explicit(&g_checkpoint_hits[i], 1ULL, memory_order_relaxed);
            return;
        }
    }
}

uint32_t proteus_morph_registry_count(void) {
    pthread_mutex_lock(&g_registry_lock);
    const uint32_t count = g_registry_count;
    pthread_mutex_unlock(&g_registry_lock);
    return count;
}

const proteus_morph_desc_t *proteus_morph_registry_get(uint32_t index) {
    pthread_mutex_lock(&g_registry_lock);
    const proteus_morph_desc_t *desc =
        (index < g_registry_count) ? g_registry[index] : NULL;
    pthread_mutex_unlock(&g_registry_lock);
    return desc;
}

uint64_t proteus_morph_checkpoint_hits(uint32_t fn_id) {
    const uint32_t count =
        atomic_load_explicit(&g_checkpoint_slot_count, memory_order_acquire);

    if (fn_id == UINT32_MAX) {
        return atomic_load_explicit(&g_checkpoint_total, memory_order_relaxed);
    }
    for (uint32_t i = 0U; i < count; ++i) {
        if (atomic_load_explicit(&g_checkpoint_fn_ids[i], memory_order_relaxed) == fn_id) {
            return atomic_load_explicit(&g_checkpoint_hits[i], memory_order_relaxed);
        }
    }
    return 0ULL;
}
