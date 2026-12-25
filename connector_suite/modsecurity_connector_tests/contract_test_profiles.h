/* SPDX-License-Identifier: Apache-2.0 */
#ifndef MSCONNECTOR_CONTRACT_TEST_PROFILES_H
#define MSCONNECTOR_CONTRACT_TEST_PROFILES_H

#include <string.h>

#include "msconnector/transaction_contract.h"
#include "connectors/profile_registry.h"

/* The product registry contains only the four native hosts, and each of them
 * handles all phases. Common also implements finite request scopes and
 * unsupported phases, so these tests supply their own profiles for them. */
#define REQUEST_ONLY_TEST_CONNECTOR "test-request-only"
#define REQUEST_ONLY_TEST_ADAPTER "test-request-only-adapter"
#define REQUEST_ONLY_TEST_OTHER_CONNECTOR "test-request-only-other"

static const msconnector_transaction_profile contract_test_profiles[] = {
    {101U, "test-request-only", REQUEST_ONLY_TEST_CONNECTOR, REQUEST_ONLY_TEST_ADAPTER,
        MSCONNECTOR_TRANSACTION_PHASE_MASK_P1 | MSCONNECTOR_TRANSACTION_PHASE_MASK_P2,
        1, 1},
    {102U, "test-request-only-other", REQUEST_ONLY_TEST_OTHER_CONNECTOR,
        "test-request-only-other-adapter",
        MSCONNECTOR_TRANSACTION_PHASE_MASK_P1 | MSCONNECTOR_TRANSACTION_PHASE_MASK_P2,
        1, 1},
    {103U, "test-headers-only", "test-headers-only", "test-headers-only-adapter",
        MSCONNECTOR_TRANSACTION_PHASE_MASK_P1 | MSCONNECTOR_TRANSACTION_PHASE_MASK_P3,
        0, 1}
};

static inline const msconnector_transaction_profile *
contract_test_profile_find(const char *profile_name) {
    for (size_t index = 0U; index < sizeof(contract_test_profiles) /
            sizeof(contract_test_profiles[0]); ++index) {
        if (strcmp(contract_test_profiles[index].profile_name, profile_name) == 0) {
            return &contract_test_profiles[index];
        }
    }
    return msconnector_profile_registry_find(profile_name);
}

#endif
