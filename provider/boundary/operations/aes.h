// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

#ifndef AWSLC_PROVIDER_BOUNDARY_OPERATIONS_AES_H
#define AWSLC_PROVIDER_BOUNDARY_OPERATIONS_AES_H

#include "boundary/ciphers.h"

#if defined(__cplusplus)
extern "C" {
#endif

// AES, from backend/operations/ciphers/aes.c.
AWSLC_PROV_DECLARE_CIPHER_BACKEND(aes_128_ecb);
AWSLC_PROV_DECLARE_CIPHER_BACKEND(aes_192_ecb);
AWSLC_PROV_DECLARE_CIPHER_BACKEND(aes_256_ecb);
AWSLC_PROV_DECLARE_CIPHER_BACKEND(aes_128_cbc);
AWSLC_PROV_DECLARE_CIPHER_BACKEND(aes_192_cbc);
AWSLC_PROV_DECLARE_CIPHER_BACKEND(aes_256_cbc);
AWSLC_PROV_DECLARE_CIPHER_BACKEND(aes_128_cfb);
AWSLC_PROV_DECLARE_CIPHER_BACKEND(aes_192_cfb);
AWSLC_PROV_DECLARE_CIPHER_BACKEND(aes_256_cfb);
AWSLC_PROV_DECLARE_CIPHER_BACKEND(aes_128_ctr);
AWSLC_PROV_DECLARE_CIPHER_BACKEND(aes_192_ctr);
AWSLC_PROV_DECLARE_CIPHER_BACKEND(aes_256_ctr);
AWSLC_PROV_DECLARE_CIPHER_BACKEND(aes_256_xts);

// AES key wrap, from backend/operations/ciphers/aes_wrap.c. Each call wraps or,
// when |encrypt| is zero, unwraps the whole of |in|. |out| may be |in|.
//
// AWS-LC refuses a bad length before writing. An unwrap that fails its
// integrity check has already written unauthenticated plaintext, which the
// caller wipes.

// RFC 3394. A NULL |iv| is its default, and any other is 8 bytes. |out| needs
// |in_len| + 8 bytes to wrap and |in_len| - 8 to unwrap.
int awslc_prov_be_aes_wrap(const unsigned char *key, size_t key_len,
                           const unsigned char *iv, int encrypt,
                           unsigned char *out, size_t *out_len,
                           const unsigned char *in, size_t in_len);

// RFC 5649. |out_size| must cover |in_len| rounded up to a multiple of 8, plus
// 8, to wrap, and |in_len| - 8 to unwrap, whatever the padding.
int awslc_prov_be_aes_wrap_pad(const unsigned char *key, size_t key_len,
                               int encrypt, unsigned char *out, size_t *out_len,
                               size_t out_size, const unsigned char *in,
                               size_t in_len);

AWSLC_PROV_DECLARE_CIPHER_BACKEND(aes_128_gcm);
AWSLC_PROV_DECLARE_CIPHER_BACKEND(aes_192_gcm);
AWSLC_PROV_DECLARE_CIPHER_BACKEND(aes_256_gcm);
AWSLC_PROV_DECLARE_CIPHER_BACKEND(aes_128_ccm);
AWSLC_PROV_DECLARE_CIPHER_BACKEND(aes_192_ccm);
AWSLC_PROV_DECLARE_CIPHER_BACKEND(aes_256_ccm);

#if defined(__cplusplus)
}  // extern "C"
#endif

#endif  // AWSLC_PROVIDER_BOUNDARY_OPERATIONS_AES_H
