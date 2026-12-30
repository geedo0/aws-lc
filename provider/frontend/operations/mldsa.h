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

// The keydata of the ML-DSA key managers. A signature reads it at init and
// takes its own reference to |pkey|.
typedef struct {
  AWSLC_PROV_CTX *provctx;
  AWSLC_PROV_MLDSA_VARIANT variant;
  // An AWS-LC EVP_PKEY, NULL until an import or generation fills it. Never
  // mutated or replaced once set.
  void *pkey;
  int has_private;
} AWSLC_PROV_MLDSA_KEY;

// |variant|'s canonical fetch name.
const char *awslc_prov_mldsa_name(AWSLC_PROV_MLDSA_VARIANT variant);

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
