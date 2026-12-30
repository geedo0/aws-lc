// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

#ifndef AWSLC_PROVIDER_BOUNDARY_EVP_PKEY_H
#define AWSLC_PROVIDER_BOUNDARY_EVP_PKEY_H

// Entry points for a key the back side holds as an AWS-LC EVP_PKEY with a raw
// encoding, whichever family built it. Such a key is never mutated once built,
// so a reference may be shared.

#include <stddef.h>

#if defined(__cplusplus)
extern "C" {
#endif

void awslc_prov_be_pkey_free(void *key);
int awslc_prov_be_pkey_up_ref(void *key);

// Write |key|'s raw public or private key into |out_size| bytes at |out|. A
// NULL |out| sets |*out_len| to the length; an |out_size| short of it fails.
// For some key types a |key| with no private half still answers its length.
int awslc_prov_be_pkey_get_public(const void *key, unsigned char *out,
                                  size_t out_size, size_t *out_len);
int awslc_prov_be_pkey_get_private(const void *key, unsigned char *out,
                                   size_t out_size, size_t *out_len);

// Whether |key| holds the seed it was expanded from. Leaves AWS-LC's queue as
// it found it.
int awslc_prov_be_pkey_has_seed(const void *key);

// As awslc_prov_be_pkey_get_private, for |key|'s seed.
int awslc_prov_be_pkey_get_seed(const void *key, unsigned char *out,
                                size_t out_size, size_t *out_len);

// Whether |pub| is exactly |key|'s raw public key.
int awslc_prov_be_pkey_public_key_matches(const void *key,
                                          const unsigned char *pub,
                                          size_t pub_len);

// Whether |a| and |b| are the same algorithm and parameter set with the same
// public key.
int awslc_prov_be_pkey_public_equal(const void *a, const void *b);

#if defined(__cplusplus)
}  // extern "C"
#endif

#endif  // AWSLC_PROVIDER_BOUNDARY_EVP_PKEY_H
