// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

#ifndef AWSLC_PROVIDER_BOUNDARY_OPERATIONS_ECX_H
#define AWSLC_PROVIDER_BOUNDARY_OPERATIONS_ECX_H

// The X25519 entry points the back side implements. A key is an AWS-LC
// EVP_PKEY, which boundary/evp_pkey.h frees, references, reads, and compares.

#include <stddef.h>

#if defined(__cplusplus)
extern "C" {
#endif

// The length of a raw private key, a raw public key, and a shared secret.
#define AWSLC_PROV_ECX_KEY_LEN 32

// A new key pair whose public key AWS-LC derives from the raw private key
// |priv|.
void *awslc_prov_be_ecx_new_private(const unsigned char *priv, size_t priv_len);

// A new public key from the raw encoding |pub|. AWS-LC checks only its length.
void *awslc_prov_be_ecx_new_public(const unsigned char *pub, size_t pub_len);

// A new key pair from AWS-LC's DRBG.
void *awslc_prov_be_ecx_generate(void);

// Write the X25519 shared secret of the private key |key| and the public key
// |peer| to |secret|. A NULL |secret| sets |*secret_len| to the length;
// otherwise it is the buffer's size on input and the bytes written on output.
int awslc_prov_be_x25519_derive(const void *key, const void *peer,
                                unsigned char *secret, size_t *secret_len);

#if defined(__cplusplus)
}  // extern "C"
#endif

#endif  // AWSLC_PROVIDER_BOUNDARY_OPERATIONS_ECX_H
