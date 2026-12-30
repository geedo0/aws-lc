// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/mem.h>
#include <openssl/nid.h>

#include "backend/evp_pkey.h"
#include "boundary/evp_pkey.h"
#include "boundary/operations/mldsa.h"

static int awslc_prov_mldsa_nid(AWSLC_PROV_MLDSA_VARIANT variant) {
  switch (variant) {
    case AWSLC_PROV_MLDSA_44:
      return NID_MLDSA44;
    case AWSLC_PROV_MLDSA_65:
      return NID_MLDSA65;
    case AWSLC_PROV_MLDSA_87:
      return NID_MLDSA87;
    case AWSLC_PROV_MLDSA_VARIANT_COUNT:
      break;
  }
  return NID_undef;
}

void *awslc_prov_be_mldsa_new_private(AWSLC_PROV_MLDSA_VARIANT variant,
                                      const unsigned char *seed,
                                      size_t seed_len,
                                      const unsigned char *priv,
                                      size_t priv_len) {
  const int nid = awslc_prov_mldsa_nid(variant);

  if (nid == NID_undef) {
    OPENSSL_PUT_ERROR(EVP, EVP_R_UNSUPPORTED_ALGORITHM);
    return NULL;
  }
  return awslc_prov_pkey_from_seed_or_expanded(nid, seed, seed_len, priv,
                                               priv_len);
}

void *awslc_prov_be_mldsa_new_public(AWSLC_PROV_MLDSA_VARIANT variant,
                                     const unsigned char *pub, size_t pub_len) {
  const int nid = awslc_prov_mldsa_nid(variant);

  if (nid == NID_undef) {
    OPENSSL_PUT_ERROR(EVP, EVP_R_UNSUPPORTED_ALGORITHM);
    return NULL;
  }
  return EVP_PKEY_pqdsa_new_raw_public_key(nid, pub, pub_len);
}

void *awslc_prov_be_mldsa_new_public_copy(const void *key) {
  const EVP_PKEY *pkey = (const EVP_PKEY *)key;
  uint8_t *pub = NULL;
  size_t pub_len = 0;
  EVP_PKEY *copy = NULL;

  if (pkey == NULL || !EVP_PKEY_get_raw_public_key(pkey, NULL, &pub_len)) {
    return NULL;
  }
  pub = OPENSSL_malloc(pub_len);
  if (pub != NULL && EVP_PKEY_get_raw_public_key(pkey, pub, &pub_len)) {
    copy = EVP_PKEY_pqdsa_new_raw_public_key(EVP_PKEY_pqdsa_get_type(pkey), pub,
                                             pub_len);
  }
  OPENSSL_free(pub);
  return copy;
}

void *awslc_prov_be_mldsa_generate(AWSLC_PROV_MLDSA_VARIANT variant) {
  const int nid = awslc_prov_mldsa_nid(variant);
  EVP_PKEY_CTX *ctx = NULL;
  EVP_PKEY *pkey = NULL;

  if (nid == NID_undef) {
    OPENSSL_PUT_ERROR(EVP, EVP_R_UNSUPPORTED_ALGORITHM);
    return NULL;
  }
  ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_PQDSA, NULL);
  if (ctx == NULL || !EVP_PKEY_CTX_pqdsa_set_params(ctx, nid) ||
      !EVP_PKEY_keygen_init(ctx) || !EVP_PKEY_keygen(ctx, &pkey)) {
    EVP_PKEY_free(pkey);
    pkey = NULL;
  }
  EVP_PKEY_CTX_free(ctx);
  return pkey;
}

// AWS-LC's EVP_PKEY_check does not take ML-DSA keys. Its parser derives the
// public key from an expanded private key, so parsing |key|'s again supplies
// the pair to compare with.
int awslc_prov_be_mldsa_check_private(const void *key) {
  const EVP_PKEY *pkey = (const EVP_PKEY *)key;
  uint8_t *priv = NULL;
  size_t priv_len = 0;
  EVP_PKEY *derived = NULL;
  int ok = 0;

  if (pkey == NULL || !EVP_PKEY_get_raw_private_key(pkey, NULL, &priv_len)) {
    return 0;
  }
  priv = OPENSSL_malloc(priv_len);
  if (priv != NULL && EVP_PKEY_get_raw_private_key(pkey, priv, &priv_len)) {
    derived = awslc_prov_pkey_from_seed_or_expanded(
        EVP_PKEY_pqdsa_get_type(pkey), NULL, 0, priv, priv_len);
    ok = awslc_prov_be_pkey_public_equal(pkey, derived);
  }
  OPENSSL_free(priv);
  EVP_PKEY_free(derived);
  return ok;
}
