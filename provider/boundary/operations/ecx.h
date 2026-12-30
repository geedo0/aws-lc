// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

#ifndef AWSLC_PROVIDER_BOUNDARY_OPERATIONS_ECX_H
#define AWSLC_PROVIDER_BOUNDARY_OPERATIONS_ECX_H

// The X25519 and Ed25519 entry points the back side implements. A key is an
// AWS-LC EVP_PKEY, which boundary/evp_pkey.h frees, references, reads, and
// compares.

#include <stddef.h>

#if defined(__cplusplus)
extern "C" {
#endif

typedef enum {
  AWSLC_PROV_ECX_X25519 = 0,
  AWSLC_PROV_ECX_ED25519,
  AWSLC_PROV_ECX_TYPE_COUNT
} AWSLC_PROV_ECX_TYPE;

// The length of a raw private key, a raw public key, and a shared secret. The
// raw Ed25519 private key is the RFC 8032 seed.
#define AWSLC_PROV_ECX_KEY_LEN 32

#define AWSLC_PROV_ED25519_SIG_LEN 64

// A new key pair whose public key AWS-LC derives from the raw private key
// |priv|.
void *awslc_prov_be_ecx_new_private(AWSLC_PROV_ECX_TYPE type,
                                    const unsigned char *priv, size_t priv_len);

// A new public key from the raw encoding |pub|. AWS-LC checks only its length.
void *awslc_prov_be_ecx_new_public(AWSLC_PROV_ECX_TYPE type,
                                   const unsigned char *pub, size_t pub_len);

// A new key pair from AWS-LC's DRBG.
void *awslc_prov_be_ecx_generate(AWSLC_PROV_ECX_TYPE type);

// Write the X25519 shared secret of the private key |key| and the public key
// |peer| to |secret|. A NULL |secret| sets |*secret_len| to the length;
// otherwise it is the buffer's size on input and the bytes written on output.
int awslc_prov_be_x25519_derive(const void *key, const void *peer,
                                unsigned char *secret, size_t *secret_len);

// Sign the message |msg| with the Ed25519 key |key|, or verify |sig| over it.
// |sig| has room for AWSLC_PROV_ED25519_SIG_LEN bytes when signing.
int awslc_prov_be_ed25519_sign(const void *key, const unsigned char *msg,
                               size_t msg_len, unsigned char *sig);
int awslc_prov_be_ed25519_verify(const void *key, const unsigned char *msg,
                                 size_t msg_len, const unsigned char *sig,
                                 size_t sig_len);

// As above for Ed25519ph under |context|, whose length AWS-LC bounds. |input|
// is the message, or with |prehashed| its SHA-512 digest.
int awslc_prov_be_ed25519ph_sign(const void *key, int prehashed,
                                 const unsigned char *context,
                                 size_t context_len, const unsigned char *input,
                                 size_t input_len, unsigned char *sig);
int awslc_prov_be_ed25519ph_verify(const void *key, int prehashed,
                                   const unsigned char *context,
                                   size_t context_len,
                                   const unsigned char *input, size_t input_len,
                                   const unsigned char *sig, size_t sig_len);

// Write the DER AlgorithmIdentifier of an Ed25519 signature into |out_size|
// bytes at |out|.
int awslc_prov_be_ed25519_algorithm_id(unsigned char *out, size_t out_size,
                                       size_t *out_len);

#if defined(__cplusplus)
}  // extern "C"
#endif

#endif  // AWSLC_PROVIDER_BOUNDARY_OPERATIONS_ECX_H
