// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

#ifndef AWSLC_PROVIDER_BACKEND_EVP_PKEY_H
#define AWSLC_PROVIDER_BACKEND_EVP_PKEY_H

// Back-side EVP_PKEY helpers. These name AWS-LC types, so this header is never
// part of the boundary.

#include <openssl/base.h>

#if defined(__cplusplus)
extern "C" {
#endif

// A new |nid| private key that AWS-LC parses and validates from |seed|, the
// expanded key |priv|, or both, wrapped as a PKCS#8 private key of the shape
// ML-KEM and ML-DSA share. A NULL pointer is an absent value. The key keeps any
// seed it was given.
EVP_PKEY *awslc_prov_pkey_from_seed_or_expanded(int nid, const uint8_t *seed,
                                                size_t seed_len,
                                                const uint8_t *priv,
                                                size_t priv_len);

#if defined(__cplusplus)
}  // extern "C"
#endif

#endif  // AWSLC_PROVIDER_BACKEND_EVP_PKEY_H
