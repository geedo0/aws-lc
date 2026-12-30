// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

#ifndef AWSLC_PROVIDER_BOUNDARY_OPERATIONS_HKDF_H
#define AWSLC_PROVIDER_BOUNDARY_OPERATIONS_HKDF_H

// The HKDF and TLS 1.3 KDF entry points the back side implements. |digest| is
// any name awslc_prov_digest_canonical_name accepts. An absent |salt| is NULL
// and an empty one is not: they derive the same bytes, but AWS-LC never
// approves the empty one.

#include <stddef.h>

#if defined(__cplusplus)
extern "C" {
#endif

int awslc_prov_be_hkdf(const char *digest, const unsigned char *key,
                       size_t key_len, const unsigned char *salt,
                       size_t salt_len, const unsigned char *info,
                       size_t info_len, unsigned char *out, size_t out_len);

// |out_len| must be exactly the digest's length.
int awslc_prov_be_hkdf_extract(const char *digest, const unsigned char *key,
                               size_t key_len, const unsigned char *salt,
                               size_t salt_len, unsigned char *out,
                               size_t out_len);

int awslc_prov_be_hkdf_expand(const char *digest, const unsigned char *prk,
                              size_t prk_len, const unsigned char *info,
                              size_t info_len, unsigned char *out,
                              size_t out_len);

// HKDF-Expand-Label (RFC 8446, section 7.1). AWS-LC puts "tls13 " before
// |label|.
int awslc_prov_be_tls13_kdf_expand(const char *digest, const unsigned char *prk,
                                   size_t prk_len, const unsigned char *label,
                                   size_t label_len, const unsigned char *data,
                                   size_t data_len, unsigned char *out,
                                   size_t out_len);

// One step down the RFC 8446 key schedule: extracts |key|, salted with the
// secret that expands from |prev| under |label|. A NULL |key| or |prev| is the
// schedule's zero value. |out_len| must be exactly the digest's length.
int awslc_prov_be_tls13_kdf_extract(const char *digest,
                                    const unsigned char *key, size_t key_len,
                                    const unsigned char *prev, size_t prev_len,
                                    const unsigned char *label,
                                    size_t label_len, unsigned char *out,
                                    size_t out_len);

#if defined(__cplusplus)
}  // extern "C"
#endif

#endif  // AWSLC_PROVIDER_BOUNDARY_OPERATIONS_HKDF_H
