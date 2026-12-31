// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

#ifndef AWSLC_PROVIDER_BOUNDARY_OPERATIONS_EC_H
#define AWSLC_PROVIDER_BOUNDARY_OPERATIONS_EC_H

// The EC entry points the back side implements. A key is an AWS-LC EC_KEY that
// always holds a public key and is never mutated once built, so a reference may
// be shared.

#include <stddef.h>

#include "boundary/utils.h"

#if defined(__cplusplus)
extern "C" {
#endif

typedef enum {
  AWSLC_PROV_EC_CURVE_NONE = 0,
  AWSLC_PROV_EC_P224,
  AWSLC_PROV_EC_P256,
  AWSLC_PROV_EC_P384,
  AWSLC_PROV_EC_P521,
  AWSLC_PROV_EC_SECP256K1,
  AWSLC_PROV_EC_BRAINPOOL_P224R1,
  AWSLC_PROV_EC_BRAINPOOL_P256R1,
  AWSLC_PROV_EC_BRAINPOOL_P320R1,
  AWSLC_PROV_EC_BRAINPOOL_P384R1,
  AWSLC_PROV_EC_BRAINPOOL_P512R1,
  AWSLC_PROV_EC_CURVE_COUNT
} AWSLC_PROV_EC_CURVE;

// SEC 1 point encodings, each valued as its leading octet without the y bit.
typedef enum {
  AWSLC_PROV_EC_COMPRESSED = 2,
  AWSLC_PROV_EC_UNCOMPRESSED = 4,
  AWSLC_PROV_EC_HYBRID = 6,
} AWSLC_PROV_EC_POINT_FORMAT;

// The longest private key and encoded point, both on P-521.
#define AWSLC_PROV_EC_MAX_SCALAR_LEN 66
#define AWSLC_PROV_EC_MAX_POINT_LEN (1 + 2 * 66)

typedef enum {
  // The curve's domain parameters.
  AWSLC_PROV_EC_FIELD_P = 0,
  AWSLC_PROV_EC_FIELD_A,
  AWSLC_PROV_EC_FIELD_B,
  AWSLC_PROV_EC_ORDER,
  AWSLC_PROV_EC_COFACTOR,
  // The public key's affine coordinates.
  AWSLC_PROV_EC_PUBLIC_X,
  AWSLC_PROV_EC_PUBLIC_Y,
  AWSLC_PROV_EC_VALUE_COUNT
} AWSLC_PROV_EC_VALUE;

// Zero for a |curve| that names none.
int awslc_prov_be_ec_order_bits(AWSLC_PROV_EC_CURVE curve);

// The longest DER ECDSA signature |curve| produces, or zero.
size_t awslc_prov_be_ec_max_signature_len(AWSLC_PROV_EC_CURVE curve);

// A new key on |curve| from the encoded point |pub| and the scalar |priv|. A
// NULL |pub| or |priv->data| is absent, and one must be present. AWS-LC refuses
// a point that is not on the curve or not |priv|'s public key, and derives the
// public key when only |priv| is present.
void *awslc_prov_be_ec_new(AWSLC_PROV_EC_CURVE curve, const unsigned char *pub,
                           size_t pub_len, const AWSLC_PROV_BN_BYTES *priv);

// A new key holding only |ec|'s public key.
void *awslc_prov_be_ec_new_public_copy(const void *ec);

// A new key pair on |curve| by FIPS 186-5 key generation.
void *awslc_prov_be_ec_generate(AWSLC_PROV_EC_CURVE curve);

void awslc_prov_be_ec_free(void *ec);
int awslc_prov_be_ec_up_ref(void *ec);

// AWS-LC's FIPS validation of |ec|, including that its two halves match when it
// has both.
int awslc_prov_be_ec_check(const void *ec);

// Whether |a| and |b|, keys on one curve, have the same public key.
int awslc_prov_be_ec_public_equal(const void *a, const void *b);

// |ec|'s private key as a BIGNUM that lives as long as |ec|, or NULL.
const void *awslc_prov_be_ec_get0_private(const void *ec);

// |value| of |curve|, or of |ec|'s public key, as a new BIGNUM to release with
// awslc_prov_be_ec_value_free. |ec| is read only for a coordinate.
void *awslc_prov_be_ec_value_new(AWSLC_PROV_EC_CURVE curve, const void *ec,
                                 AWSLC_PROV_EC_VALUE value);
void awslc_prov_be_ec_value_free(void *value);

// Encode |ec|'s public key, or |curve|'s generator when |ec| is NULL.
int awslc_prov_be_ec_encode_point(
    AWSLC_PROV_EC_CURVE curve, const void *ec,
    AWSLC_PROV_EC_POINT_FORMAT format,
    unsigned char out[AWSLC_PROV_EC_MAX_POINT_LEN], size_t *out_len);

typedef enum {
  AWSLC_PROV_ECDSA_SIGN = 0,
  AWSLC_PROV_ECDSA_VERIFY,
  AWSLC_PROV_ECDSA_DIGEST_SIGN,
  AWSLC_PROV_ECDSA_DIGEST_VERIFY,
} AWSLC_PROV_ECDSA_OPERATION;

// AWS-LC refuses to sign into less than its own bound for the curve, which on
// P-521 is two bytes above awslc_prov_be_ec_max_signature_len.
#define AWSLC_PROV_ECDSA_MAX_SIGNATURE_LEN 141
#define AWSLC_PROV_ECDSA_MAX_ALGORITHM_ID_LEN 16

// Whether |operation| is DIGEST_SIGN or DIGEST_VERIFY.
int awslc_prov_be_ecdsa_operation_is_digest(
    AWSLC_PROV_ECDSA_OPERATION operation);

// A new |operation| over |ec|, holding its own reference to it. |digest| is
// required for the digest operations and ignored by the others.
void *awslc_prov_be_ecdsa_new(void *ec, AWSLC_PROV_ECDSA_OPERATION operation,
                              const char *digest);
void *awslc_prov_be_ecdsa_dup(const void *sig);
void awslc_prov_be_ecdsa_free(void *sig);

// Fails in a digest operation, whose digest is fixed at creation.
int awslc_prov_be_ecdsa_set_digest(void *sig, const char *digest);
// With a digest set, fails unless |size| is its size.
int awslc_prov_be_ecdsa_set_digest_size(void *sig, size_t size);

// The digest's OpenSSL canonical name, or NULL when there is none.
const char *awslc_prov_be_ecdsa_digest(const void *sig);
// The digest's size, else the size set, else zero.
size_t awslc_prov_be_ecdsa_digest_size(const void *sig);
// |sig| must be non-NULL.
AWSLC_PROV_ECDSA_OPERATION awslc_prov_be_ecdsa_operation(const void *sig);

// The DER AlgorithmIdentifier of the signature |sig|'s digest makes. Fails when
// there is no digest, or none is registered for it.
int awslc_prov_be_ecdsa_algorithm_id(
    const void *sig, unsigned char out[AWSLC_PROV_ECDSA_MAX_ALGORITHM_ID_LEN],
    size_t *out_len);

// For the digest operations.
int awslc_prov_be_ecdsa_update(void *sig, const unsigned char *data,
                               size_t len);
int awslc_prov_be_ecdsa_sign_final(
    void *sig, unsigned char out[AWSLC_PROV_ECDSA_MAX_SIGNATURE_LEN],
    size_t *out_len);
int awslc_prov_be_ecdsa_verify_final(void *sig, const unsigned char *in,
                                     size_t in_len);

// For the others. AWS-LC does not compare |tbs_len| with the digest.
int awslc_prov_be_ecdsa_sign(
    void *sig, unsigned char out[AWSLC_PROV_ECDSA_MAX_SIGNATURE_LEN],
    size_t *out_len, const unsigned char *tbs, size_t tbs_len);
int awslc_prov_be_ecdsa_verify(void *sig, const unsigned char *in,
                               size_t in_len, const unsigned char *tbs,
                               size_t tbs_len);

// ECDH with |ec| as the own key, holding its own reference to it.
void *awslc_prov_be_ecdh_new(void *ec);
void *awslc_prov_be_ecdh_dup(void *ecdh);
void awslc_prov_be_ecdh_free(void *ecdh);

// AWS-LC refuses a peer on another curve, and |ecdh| keeps any peer it had.
int awslc_prov_be_ecdh_set_peer(void *ecdh, void *ec);

// The shared secret, truncated to |*out_len| when it is shorter. A NULL |out|
// sets |*out_len| to the whole length.
int awslc_prov_be_ecdh_derive(void *ecdh, unsigned char *out, size_t *out_len);

// |out_len| bytes of the ANSI X9.63 KDF over the whole shared secret and
// |info|.
int awslc_prov_be_ecdh_derive_x963(void *ecdh, const char *digest,
                                   const unsigned char *info, size_t info_len,
                                   unsigned char *out, size_t out_len);

#if defined(__cplusplus)
}  // extern "C"
#endif

#endif  // AWSLC_PROVIDER_BOUNDARY_OPERATIONS_EC_H
