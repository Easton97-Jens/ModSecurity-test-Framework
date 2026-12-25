/* SPDX-License-Identifier: Apache-2.0 */
#ifndef MSCONNECTOR_COMPANION_TEST_PROFILES_H
#define MSCONNECTOR_COMPANION_TEST_PROFILES_H

#include <string.h>

#include "msconnector/transaction_contract.h"
#include "parent_features.h"
#include "connectors/profile_registry.h"

/* The product registry contains only the four native hosts, and each of them
 * handles all phases directly. Common also implements finite request scopes
 * and unsupported phases, so these tests supply their own profiles for them.
 * A Connector with the response companion has one more phase mask. */
#if PARENT_HAS_COMPANION
#define COMPANION_PHASES(mask) (mask),
#else
#define COMPANION_PHASES(mask)
#endif
#define COMPANION_TEST_CONNECTOR "test-companion"
#define COMPANION_TEST_ADAPTER "test-companion-adapter"
#define COMPANION_TEST_OTHER_CONNECTOR "test-companion-other"

static const msconnector_transaction_profile companion_test_profiles[] = {
    {101U, "test-companion", COMPANION_TEST_CONNECTOR, COMPANION_TEST_ADAPTER,
        MSCONNECTOR_TRANSACTION_PHASE_MASK_P1 | MSCONNECTOR_TRANSACTION_PHASE_MASK_P2,
        COMPANION_PHASES(MSCONNECTOR_TRANSACTION_PHASE_MASK_P3 |
            MSCONNECTOR_TRANSACTION_PHASE_MASK_P4)
        1, 1},
    {102U, "test-companion-other", COMPANION_TEST_OTHER_CONNECTOR,
        "test-companion-other-adapter",
        MSCONNECTOR_TRANSACTION_PHASE_MASK_P1 | MSCONNECTOR_TRANSACTION_PHASE_MASK_P2,
        COMPANION_PHASES(MSCONNECTOR_TRANSACTION_PHASE_MASK_P3 |
            MSCONNECTOR_TRANSACTION_PHASE_MASK_P4)
        1, 1},
    {103U, "test-headers-only", "test-headers-only", "test-headers-only-adapter",
        MSCONNECTOR_TRANSACTION_PHASE_MASK_P1 | MSCONNECTOR_TRANSACTION_PHASE_MASK_P3,
        COMPANION_PHASES(0U) 0, 1}
};

static inline const msconnector_transaction_profile *
companion_test_profile_find(const char *profile_name) {
    for (size_t index = 0U; index < sizeof(companion_test_profiles) /
            sizeof(companion_test_profiles[0]); ++index) {
        if (strcmp(companion_test_profiles[index].profile_name, profile_name) == 0) {
            return &companion_test_profiles[index];
        }
    }
    return msconnector_profile_registry_find(profile_name);
}

#endif
