// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

#ifndef AWSLC_PROVIDER_BOUNDARY_OPERATIONS_MLDSA_H
#define AWSLC_PROVIDER_BOUNDARY_OPERATIONS_MLDSA_H

// The ML-DSA signature entry points the back side implements. A key is an
// AWS-LC EVP_PKEY from boundary/evp_pkey.h.

#include <stddef.h>

#if defined(__cplusplus)
extern "C" {
#endif

// The longest context string FIPS 204 can encode.
#define AWSLC_PROV_MLDSA_MAX_CONTEXT_LEN 255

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
