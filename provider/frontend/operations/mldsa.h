// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

#ifndef AWSLC_PROVIDER_FRONTEND_OPERATIONS_MLDSA_H
#define AWSLC_PROVIDER_FRONTEND_OPERATIONS_MLDSA_H

#include <openssl/core.h>

#include "boundary/operations/mldsa.h"
#include "frontend/provider.h"

#if defined(__cplusplus)
extern "C" {
#endif

// frontend/operations/keymgmt/mldsa.c
extern const OSSL_DISPATCH awslc_prov_mldsa_44_keymgmt_functions[];
extern const OSSL_DISPATCH awslc_prov_mldsa_65_keymgmt_functions[];
extern const OSSL_DISPATCH awslc_prov_mldsa_87_keymgmt_functions[];

// frontend/operations/signature/mldsa.c
extern const OSSL_DISPATCH awslc_prov_mldsa_signature_functions[];

#if defined(__cplusplus)
}  // extern "C"
#endif

#endif  // AWSLC_PROVIDER_FRONTEND_OPERATIONS_MLDSA_H
