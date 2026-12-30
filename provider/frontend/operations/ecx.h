// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

#ifndef AWSLC_PROVIDER_FRONTEND_OPERATIONS_ECX_H
#define AWSLC_PROVIDER_FRONTEND_OPERATIONS_ECX_H

#include <openssl/core.h>

#include "frontend/provider.h"

#if defined(__cplusplus)
extern "C" {
#endif

// The canonical fetch name of the key manager and the key exchange.
#define AWSLC_PROV_X25519_NAME "X25519"

// The keydata of the X25519 key manager. An operation reads it at init and
// takes its own reference to |pkey|.
typedef struct {
  AWSLC_PROV_CTX *provctx;
  // An AWS-LC EVP_PKEY, NULL until an import, generation, or set_params fills
  // it. set_params may replace it but never mutates it.
  void *pkey;
  int has_private;
} AWSLC_PROV_ECX_KEY;

// frontend/operations/keymgmt/ecx.c
extern const OSSL_DISPATCH awslc_prov_x25519_keymgmt_functions[];

// frontend/operations/keyexch/x25519.c
extern const OSSL_DISPATCH awslc_prov_x25519_keyexch_functions[];

#if defined(__cplusplus)
}  // extern "C"
#endif

#endif  // AWSLC_PROVIDER_FRONTEND_OPERATIONS_ECX_H
