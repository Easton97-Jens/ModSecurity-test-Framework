/* Test-only observer allocation boundary; never link into release artifacts. */
#ifndef MSCONNECTOR_NATIVE_LIFECYCLE_OBSERVER_H
#define MSCONNECTOR_NATIVE_LIFECYCLE_OBSERVER_H
#include <stdint.h>
#include <stddef.h>
#include "msconnector/transaction_contract.h"
#include <modsecurity/transaction.h>
/* Match the selected public SDK declaration without casting away const.
 * Supported SDKs expose either mutable or const transaction IDs. A different
 * function type is deliberately rejected by C17's generic selection. */
#ifndef __cplusplus
typedef __typeof__(_Generic(&msc_new_transaction_with_id,
    Transaction *(*)(ModSecurity *, RulesSet *, char *, void *): (char *)0,
    Transaction *(*)(ModSecurity *, RulesSet *, const char *, void *): (const char *)0))
    msconnector_lifecycle_native_id_argument;
#endif
typedef struct msconnector_runtime_transaction msconnector_runtime_transaction;
uint64_t msconnector_lifecycle_host_begin(void);
int msconnector_lifecycle_host_end(uint64_t call, const void *host_context,
    const msconnector_transaction_contract *common, const Transaction *native,
    int construction_result);
uint64_t msconnector_lifecycle_host_scope_call(const void *host_context);
/* Retires observer metadata only, after real Common/native cleanup records.
 * This operation is not an observation of APR pool memory being freed. */
int msconnector_lifecycle_host_retire(const void *host_context);
uint64_t msconnector_lifecycle_runtime_scope_call(
    const msconnector_runtime_transaction *transaction);
/* Current collector counters, measured under its existing lock. Availability
 * requires actual FD admission; this operation never retires any mapping. */
typedef struct msconnector_lifecycle_observer_state {
    unsigned int live_mappings;
    unsigned int pending_calls;
    int invalid;
} msconnector_lifecycle_observer_state;
int msconnector_lifecycle_observer_snapshot(msconnector_lifecycle_observer_state *state);
#endif
