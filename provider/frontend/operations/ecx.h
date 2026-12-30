// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

#ifndef AWSLC_PROVIDER_FRONTEND_OPERATIONS_ECX_H
#define AWSLC_PROVIDER_FRONTEND_OPERATIONS_ECX_H

#include <openssl/core.h>

#include "boundary/operations/ecx.h"
#include "frontend/provider.h"

#if defined(__cplusplus)
extern "C" {
#endif

// The canonical fetch names.
#define AWSLC_PROV_X25519_NAME "X25519"
#define AWSLC_PROV_ED25519_NAME "ED25519"
#define AWSLC_PROV_ED25519PH_NAME "ED25519ph"

// The keydata of the X25519 and Ed25519 key managers. An operation reads it at
// init and takes its own reference to |pkey|.
typedef struct {
  AWSLC_PROV_CTX *provctx;
  AWSLC_PROV_ECX_TYPE type;
  // An AWS-LC EVP_PKEY, NULL until an import, generation, or set_params fills
  // it. set_params may replace it but never mutates it.
  void *pkey;
  int has_private;
} AWSLC_PROV_ECX_KEY;

// frontend/operations/keymgmt/ecx.c
extern const OSSL_DISPATCH awslc_prov_x25519_keymgmt_functions[];
extern const OSSL_DISPATCH awslc_prov_ed25519_keymgmt_functions[];

// frontend/operations/keyexch/x25519.c
extern const OSSL_DISPATCH awslc_prov_x25519_keyexch_functions[];

// frontend/operations/signature/ed25519.c
extern const OSSL_DISPATCH awslc_prov_ed25519_signature_functions[];
extern const OSSL_DISPATCH awslc_prov_ed25519ph_signature_functions[];

#if defined(__cplusplus)
}  // extern "C"
#endif

#endif  // AWSLC_PROVIDER_FRONTEND_OPERATIONS_ECX_H
