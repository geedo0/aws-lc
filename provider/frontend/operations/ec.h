// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

#ifndef AWSLC_PROVIDER_FRONTEND_OPERATIONS_EC_H
#define AWSLC_PROVIDER_FRONTEND_OPERATIONS_EC_H

#include <openssl/core.h>

#include "boundary/operations/ec.h"
#include "frontend/provider.h"

#if defined(__cplusplus)
extern "C" {
#endif

// What OpenSSL's encoders and checks read from a key besides its key material.
// AWS-LC uses none of it.
typedef struct {
  AWSLC_PROV_EC_POINT_FORMAT point_format;
  // Whether an encoded private key carries the public key too.
  int include_public;
  // A static OSSL_PKEY_EC_GROUP_CHECK_* name.
  const char *group_check;
} AWSLC_PROV_EC_SETTINGS;

// The keydata of the EC key manager. A signature or key exchange reads it at
// init and takes its own reference to |ec|.
typedef struct {
  AWSLC_PROV_CTX *provctx;
  AWSLC_PROV_EC_CURVE curve;
  // An AWS-LC EC_KEY *, NULL in a key that has only its curve. Never mutated;
  // setting an encoded public key replaces it.
  void *ec;
  int has_private;
  AWSLC_PROV_EC_SETTINGS settings;
} AWSLC_PROV_EC_KEY;

// frontend/operations/keymgmt/ec.c
extern const OSSL_DISPATCH awslc_prov_ec_keymgmt_functions[];

// frontend/operations/keyexch/ecdh.c
extern const OSSL_DISPATCH awslc_prov_ecdh_keyexch_functions[];

// frontend/operations/signature/ecdsa.c
extern const OSSL_DISPATCH awslc_prov_ecdsa_signature_functions[];

#if defined(__cplusplus)
}  // extern "C"
#endif

#endif  // AWSLC_PROVIDER_FRONTEND_OPERATIONS_EC_H
