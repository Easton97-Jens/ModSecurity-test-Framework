/* SPDX-License-Identifier: Apache-2.0 */
#ifndef MSCONNECTOR_TEST_PARENT_FEATURES_H
#define MSCONNECTOR_TEST_PARENT_FEATURES_H

#include "msconnector/transaction_contract.h"

/* The response companion was removed from the Connector. Until every supported
 * Connector revision is free of it, tests check it only where it exists. */
#ifdef MSCONNECTOR_TRANSACTION_CORRELATION_CAPACITY
#define PARENT_HAS_COMPANION 1
#else
#define PARENT_HAS_COMPANION 0
#endif

#endif
