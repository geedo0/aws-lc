// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

#ifndef AWSLC_PROVIDER_BOUNDARY_OPERATIONS_PBKDF2_H
#define AWSLC_PROVIDER_BOUNDARY_OPERATIONS_PBKDF2_H

#include <stddef.h>
#include <stdint.h>

#if defined(__cplusplus)
extern "C" {
#endif

// PBKDF2 with HMAC over |digest|, any name awslc_prov_digest_canonical_name
// accepts.
int awslc_prov_be_pbkdf2(const char *digest, const unsigned char *pass,
                         size_t pass_len, const unsigned char *salt,
                         size_t salt_len, uint32_t iterations,
                         unsigned char *out, size_t out_len);

#if defined(__cplusplus)
}  // extern "C"
#endif

#endif  // AWSLC_PROVIDER_BOUNDARY_OPERATIONS_PBKDF2_H
