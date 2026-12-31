// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

#ifndef AWSLC_PROVIDER_BOUNDARY_OPERATIONS_SCRYPT_H
#define AWSLC_PROVIDER_BOUNDARY_OPERATIONS_SCRYPT_H

#include <stddef.h>
#include <stdint.h>

#if defined(__cplusplus)
extern "C" {
#endif

// scrypt (RFC 7914) limited to |max_mem| bytes, where zero means AWS-LC's own
// limit of 32 MiB. A NULL |out| only checks the parameters, at the cost of a
// full derivation.
int awslc_prov_be_scrypt(const unsigned char *pass, size_t pass_len,
                         const unsigned char *salt, size_t salt_len, uint64_t n,
                         uint64_t r, uint64_t p, uint64_t max_mem,
                         unsigned char *out, size_t out_len);

#if defined(__cplusplus)
}  // extern "C"
#endif

#endif  // AWSLC_PROVIDER_BOUNDARY_OPERATIONS_SCRYPT_H
