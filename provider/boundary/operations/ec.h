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

#if defined(__cplusplus)
}  // extern "C"
#endif

#endif  // AWSLC_PROVIDER_BOUNDARY_OPERATIONS_EC_H
