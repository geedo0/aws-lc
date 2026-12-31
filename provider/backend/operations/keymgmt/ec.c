// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/ec_key.h>
#include <openssl/nid.h>

#include "backend/utils.h"
#include "boundary/operations/ec.h"
#include "boundary/utils.h"

static const int awslc_prov_ec_nids[AWSLC_PROV_EC_CURVE_COUNT] = {
    [AWSLC_PROV_EC_CURVE_NONE] = NID_undef,
    [AWSLC_PROV_EC_P224] = NID_secp224r1,
    [AWSLC_PROV_EC_P256] = NID_X9_62_prime256v1,
    [AWSLC_PROV_EC_P384] = NID_secp384r1,
    [AWSLC_PROV_EC_P521] = NID_secp521r1,
    [AWSLC_PROV_EC_SECP256K1] = NID_secp256k1,
    [AWSLC_PROV_EC_BRAINPOOL_P224R1] = NID_brainpoolP224r1,
    [AWSLC_PROV_EC_BRAINPOOL_P256R1] = NID_brainpoolP256r1,
    [AWSLC_PROV_EC_BRAINPOOL_P320R1] = NID_brainpoolP320r1,
    [AWSLC_PROV_EC_BRAINPOOL_P384R1] = NID_brainpoolP384r1,
    [AWSLC_PROV_EC_BRAINPOOL_P512R1] = NID_brainpoolP512r1,
};

// |curve|'s static group, which needs no free.
static const EC_GROUP *awslc_prov_ec_group(AWSLC_PROV_EC_CURVE curve) {
  return EC_GROUP_new_by_curve_name(awslc_prov_ec_nids[curve]);
}

int awslc_prov_be_ec_order_bits(AWSLC_PROV_EC_CURVE curve) {
  const EC_GROUP *group = awslc_prov_ec_group(curve);

  return group == NULL ? 0 : EC_GROUP_order_bits(group);
}

size_t awslc_prov_be_ec_max_signature_len(AWSLC_PROV_EC_CURVE curve) {
  const size_t order_bits = (size_t)awslc_prov_be_ec_order_bits(curve);

  if (order_bits == 0) {
    return 0;
  }
  // SEQUENCE { INTEGER, INTEGER }, each at most the order. ECDSA_SIG_max_len is
  // two bytes longer on P-521, more than OpenSSL's callers allow for.
  const size_t integer_len = 2 + order_bits / 8 + 1;
  const size_t header_len = 2 * integer_len < 128 ? 2 : 3;

  return header_len + 2 * integer_len;
}

void *awslc_prov_be_ec_new(AWSLC_PROV_EC_CURVE curve, const unsigned char *pub,
                           size_t pub_len, const AWSLC_PROV_BN_BYTES *priv) {
  const EC_GROUP *group = awslc_prov_ec_group(curve);
  EC_KEY *ec = NULL;
  EC_POINT *point = NULL;
  BIGNUM *scalar = NULL;
  int ok = 0;

  if (group == NULL) {
    return NULL;
  }
  ec = EC_KEY_new();
  point = EC_POINT_new(group);
  ok = ec != NULL && point != NULL && EC_KEY_set_group(ec, group);

  if (ok && priv->data != NULL) {
    scalar = awslc_prov_bn_from_bytes(priv);
    ok = scalar != NULL && EC_KEY_set_private_key(ec, scalar);
  }
  if (ok && pub != NULL) {
    ok = EC_POINT_oct2point(group, point, pub, pub_len, NULL);
  } else if (ok) {
    ok = scalar != NULL && EC_POINT_mul(group, point, scalar, NULL, NULL, NULL);
  }
  ok = ok && EC_KEY_set_public_key(ec, point) && EC_KEY_check_key(ec);

  EC_POINT_free(point);
  BN_clear_free(scalar);
  if (!ok) {
    EC_KEY_free(ec);
    return NULL;
  }
  return ec;
}

void *awslc_prov_be_ec_new_public_copy(const void *ec) {
  const EC_KEY *key = (const EC_KEY *)ec;
  EC_KEY *copy = EC_KEY_new();

  if (copy == NULL || !EC_KEY_set_group(copy, EC_KEY_get0_group(key)) ||
      !EC_KEY_set_public_key(copy, EC_KEY_get0_public_key(key))) {
    EC_KEY_free(copy);
    return NULL;
  }
  return copy;
}

void *awslc_prov_be_ec_generate(AWSLC_PROV_EC_CURVE curve) {
  EC_KEY *ec = EC_KEY_new_by_curve_name(awslc_prov_ec_nids[curve]);

  if (ec == NULL || !EC_KEY_generate_key_fips(ec)) {
    EC_KEY_free(ec);
    return NULL;
  }
  return ec;
}

void awslc_prov_be_ec_free(void *ec) { EC_KEY_free((EC_KEY *)ec); }

int awslc_prov_be_ec_up_ref(void *ec) { return EC_KEY_up_ref((EC_KEY *)ec); }

int awslc_prov_be_ec_check(const void *ec) {
  return EC_KEY_check_fips((const EC_KEY *)ec);
}

int awslc_prov_be_ec_public_equal(const void *a, const void *b) {
  const EC_KEY *key_a = (const EC_KEY *)a;
  const EC_KEY *key_b = (const EC_KEY *)b;

  return EC_POINT_cmp(EC_KEY_get0_group(key_a), EC_KEY_get0_public_key(key_a),
                      EC_KEY_get0_public_key(key_b), NULL) == 0;
}

const void *awslc_prov_be_ec_get0_private(const void *ec) {
  return EC_KEY_get0_private_key((const EC_KEY *)ec);
}

void *awslc_prov_be_ec_value_new(AWSLC_PROV_EC_CURVE curve, const void *ec,
                                 AWSLC_PROV_EC_VALUE value) {
  const EC_GROUP *group = awslc_prov_ec_group(curve);
  BIGNUM *bn = NULL;
  int ok = 0;

  if (group == NULL) {
    return NULL;
  }
  bn = BN_new();
  if (bn == NULL) {
    return NULL;
  }
  switch (value) {
    case AWSLC_PROV_EC_FIELD_P:
      ok = EC_GROUP_get_curve_GFp(group, bn, NULL, NULL, NULL);
      break;
    case AWSLC_PROV_EC_FIELD_A:
      ok = EC_GROUP_get_curve_GFp(group, NULL, bn, NULL, NULL);
      break;
    case AWSLC_PROV_EC_FIELD_B:
      ok = EC_GROUP_get_curve_GFp(group, NULL, NULL, bn, NULL);
      break;
    case AWSLC_PROV_EC_ORDER:
      ok = BN_copy(bn, EC_GROUP_get0_order(group)) != NULL;
      break;
    case AWSLC_PROV_EC_COFACTOR:
      ok = EC_GROUP_get_cofactor(group, bn, NULL);
      break;
    case AWSLC_PROV_EC_PUBLIC_X:
      ok = EC_POINT_get_affine_coordinates_GFp(
          group, EC_KEY_get0_public_key((const EC_KEY *)ec), bn, NULL, NULL);
      break;
    case AWSLC_PROV_EC_PUBLIC_Y:
      ok = EC_POINT_get_affine_coordinates_GFp(
          group, EC_KEY_get0_public_key((const EC_KEY *)ec), NULL, bn, NULL);
      break;
    case AWSLC_PROV_EC_VALUE_COUNT:
      break;
  }
  if (!ok) {
    BN_free(bn);
    return NULL;
  }
  return bn;
}

void awslc_prov_be_ec_value_free(void *value) { BN_free((BIGNUM *)value); }

int awslc_prov_be_ec_encode_point(
    AWSLC_PROV_EC_CURVE curve, const void *ec,
    AWSLC_PROV_EC_POINT_FORMAT format,
    unsigned char out[AWSLC_PROV_EC_MAX_POINT_LEN], size_t *out_len) {
  const EC_GROUP *group = awslc_prov_ec_group(curve);
  const EC_POINT *point = NULL;

  if (group == NULL) {
    return 0;
  }
  point = ec == NULL ? EC_GROUP_get0_generator(group)
                     : EC_KEY_get0_public_key((const EC_KEY *)ec);
  *out_len = EC_POINT_point2oct(group, point, (point_conversion_form_t)format,
                                out, AWSLC_PROV_EC_MAX_POINT_LEN, NULL);
  return *out_len != 0;
}
