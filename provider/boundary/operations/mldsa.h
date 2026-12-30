// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

#ifndef AWSLC_PROVIDER_BOUNDARY_OPERATIONS_MLDSA_H
#define AWSLC_PROVIDER_BOUNDARY_OPERATIONS_MLDSA_H

// The ML-DSA entry points the back side implements. A key is an AWS-LC
// EVP_PKEY, which boundary/evp_pkey.h frees, references, reads, and compares.

#include <stddef.h>

#if defined(__cplusplus)
extern "C" {
#endif

typedef enum {
  AWSLC_PROV_MLDSA_44 = 0,
  AWSLC_PROV_MLDSA_65,
  AWSLC_PROV_MLDSA_87,
  AWSLC_PROV_MLDSA_VARIANT_COUNT
} AWSLC_PROV_MLDSA_VARIANT;

// The FIPS 204 key generation seed xi, the same length for every variant.
#define AWSLC_PROV_MLDSA_SEED_LEN 32

// The longest context string FIPS 204 can encode.
#define AWSLC_PROV_MLDSA_MAX_CONTEXT_LEN 255

// A new private key that AWS-LC parses and validates from the 32-byte |seed|,
// the FIPS 204 private key |priv|, or both, wrapped as the matching RFC 9881
// PKCS#8 private key. A NULL pointer is an absent value. The key keeps any seed
// it was given. Of both, AWS-LC compares only the public keys they derive.
void *awslc_prov_be_mldsa_new_private(AWSLC_PROV_MLDSA_VARIANT variant,
                                      const unsigned char *seed,
                                      size_t seed_len,
                                      const unsigned char *priv,
                                      size_t priv_len);

// A new public key from the FIPS 204 public key |pub|. Its length is the only
// thing to validate: every string of that length encodes a public key.
void *awslc_prov_be_mldsa_new_public(AWSLC_PROV_MLDSA_VARIANT variant,
                                     const unsigned char *pub, size_t pub_len);

// A new key holding only |key|'s public key.
void *awslc_prov_be_mldsa_new_public_copy(const void *key);

// A new key pair from AWS-LC's DRBG. The key keeps its seed.
void *awslc_prov_be_mldsa_generate(AWSLC_PROV_MLDSA_VARIANT variant);

// Whether |key|'s private key is well formed and its public key is the one
// AWS-LC derives from it.
int awslc_prov_be_mldsa_check_private(const void *key);

// What to sign or verify.
typedef struct {
  // The message, or with |is_mu| the 64-byte FIPS 204 message representative mu
  // the caller computed from it. Every other length of mu is refused.
  const unsigned char *data;
  size_t len;
  int is_mu;
  // The context string. mu already covers it, so AWS-LC refuses a non-empty one
  // beside |is_mu|.
  const unsigned char *context;
  size_t context_len;
} AWSLC_PROV_MLDSA_MESSAGE;

// Sign |message| with |key| into |sig_size| bytes at |sig|, setting |*sig_len|.
// A NULL |sig| only sets |*sig_len|. AWS-LC signs hedged: the signature mixes
// in fresh randomness the caller cannot supply or turn off.
int awslc_prov_be_mldsa_sign(const void *key,
                             const AWSLC_PROV_MLDSA_MESSAGE *message,
                             unsigned char *sig, size_t *sig_len,
                             size_t sig_size);

// Whether |sig| is |key|'s signature over |message|.
int awslc_prov_be_mldsa_verify(const void *key,
                               const AWSLC_PROV_MLDSA_MESSAGE *message,
                               const unsigned char *sig, size_t sig_len);

// Write the DER AlgorithmIdentifier of |key|'s signatures into |out_size| bytes
// at |out|. A NULL |out| sets |*out_len| to the length; an |out_size| short of
// it fails.
int awslc_prov_be_mldsa_get_algorithm_id(const void *key, unsigned char *out,
                                         size_t out_size, size_t *out_len);

#if defined(__cplusplus)
}  // extern "C"
#endif

#endif  // AWSLC_PROVIDER_BOUNDARY_OPERATIONS_MLDSA_H
