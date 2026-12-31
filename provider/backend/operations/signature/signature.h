// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

#ifndef AWSLC_PROVIDER_BACKEND_OPERATIONS_SIGNATURE_SIGNATURE_H
#define AWSLC_PROVIDER_BACKEND_OPERATIONS_SIGNATURE_SIGNATURE_H

// The object behind boundary/operations/signature.h, for the families that
// make one.

#include <stddef.h>

#include <openssl/base.h>

#include "boundary/operations/signature.h"

#if defined(__cplusplus)
extern "C" {
#endif

typedef struct {
  // The key, shared by duplicates.
  EVP_PKEY *pkey;
  // Digest operations only: hashes the message and holds the EVP_PKEY_CTX.
  // NULL otherwise.
  EVP_MD_CTX *message_digest_ctx;
  // The operation over |pkey|, for the others only. NULL otherwise.
  EVP_PKEY_CTX *pkey_ctx;
  AWSLC_PROV_SIGNATURE_OPERATION operation;
  // RSA only: the PSS salt length as last set, special values unresolved.
  int saltlen;
  // ECDSA only: the input length a plain operation was told to expect without
  // being told a digest, or zero.
  size_t digest_size;
} AWSLC_PROV_SIGNATURE;

// A new |operation| over |pkey|, holding its own reference to it. |digest| is
// required for the digest operations and ignored by the others.
AWSLC_PROV_SIGNATURE *awslc_prov_signature_new(
    EVP_PKEY *pkey, AWSLC_PROV_SIGNATURE_OPERATION operation,
    const char *digest);

// The EVP_PKEY_CTX that holds |sig|'s parameters.
EVP_PKEY_CTX *awslc_prov_signature_pkey_ctx(const AWSLC_PROV_SIGNATURE *sig);

// |sig|'s digest, or NULL when there is none.
const EVP_MD *awslc_prov_signature_md(const AWSLC_PROV_SIGNATURE *sig);

// Fails in a digest operation, whose digest is fixed at creation.
int awslc_prov_signature_set_digest(AWSLC_PROV_SIGNATURE *sig,
                                    const char *digest);

#if defined(__cplusplus)
}  // extern "C"
#endif

#endif  // AWSLC_PROVIDER_BACKEND_OPERATIONS_SIGNATURE_SIGNATURE_H
