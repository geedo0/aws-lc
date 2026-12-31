// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

#ifndef AWSLC_PROVIDER_BOUNDARY_EVP_PKEY_H
#define AWSLC_PROVIDER_BOUNDARY_EVP_PKEY_H

// Entry points for a key the back side holds as an AWS-LC EVP_PKEY with a raw
// encoding: X25519, Ed25519, ML-KEM, and ML-DSA. Such a key is never mutated
// once built, so a reference may be shared.

#include <stddef.h>

#if defined(__cplusplus)
extern "C" {
#endif

// One per algorithm and parameter set.
typedef enum {
  AWSLC_PROV_PKEY_X25519 = 0,
  AWSLC_PROV_PKEY_ED25519,
  AWSLC_PROV_PKEY_MLKEM_512,
  AWSLC_PROV_PKEY_MLKEM_768,
  AWSLC_PROV_PKEY_MLKEM_1024,
  AWSLC_PROV_PKEY_MLDSA_44,
  AWSLC_PROV_PKEY_MLDSA_65,
  AWSLC_PROV_PKEY_MLDSA_87,
  AWSLC_PROV_PKEY_TYPE_COUNT
} AWSLC_PROV_PKEY_TYPE;

// A new key pair whose public key AWS-LC derives. ML-KEM and ML-DSA keys come
// from |seed|, the expanded key |priv|, or both, a NULL pointer being an absent
// value, and keep any seed they were given. Of both, AWS-LC refuses a |priv|
// that is not |seed|'s expanded key. The other types ignore |seed|.
void *awslc_prov_be_pkey_new_private(AWSLC_PROV_PKEY_TYPE type,
                                     const unsigned char *seed, size_t seed_len,
                                     const unsigned char *priv,
                                     size_t priv_len);

// A new public key from the raw encoding |pub|. AWS-LC checks its length, and
// for ML-KEM its coefficients. Every ML-DSA string of the right length encodes
// a public key.
void *awslc_prov_be_pkey_new_public(AWSLC_PROV_PKEY_TYPE type,
                                    const unsigned char *pub, size_t pub_len);

// As awslc_prov_be_pkey_new_public, but AWS-LC also refuses a key that no
// operation could use: an X25519 point of small order, or an Ed25519 string
// that is no curve point. The X25519 check costs an exchange, so a peer's share
// set as an encoded public key does not get it: the derive that follows refuses
// the same points. OpenSSL's hybrid key managers import a peer's share instead.
void *awslc_prov_be_pkey_import_public(AWSLC_PROV_PKEY_TYPE type,
                                       const unsigned char *pub,
                                       size_t pub_len);

// A new key holding only the public key of |key|, a |type| key.
void *awslc_prov_be_pkey_new_public_copy(AWSLC_PROV_PKEY_TYPE type,
                                         const void *key);

// A new key pair from AWS-LC's DRBG. ML-KEM and ML-DSA keys keep their seed.
void *awslc_prov_be_pkey_generate(AWSLC_PROV_PKEY_TYPE type);

// Whether |key|, a |type| key, is valid, and with |include_private| whether its
// halves match. X25519 and Ed25519 keys always pass: importing one checks it,
// and libcrypto runs this on the peer of every exchange.
int awslc_prov_be_pkey_check(AWSLC_PROV_PKEY_TYPE type, const void *key,
                             int include_private);

// Neither can fail, and both accept a NULL |key|.
void awslc_prov_be_pkey_free(void *key);
void awslc_prov_be_pkey_up_ref(void *key);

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
