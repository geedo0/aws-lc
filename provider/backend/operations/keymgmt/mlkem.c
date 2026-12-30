// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/experimental/kem_deterministic_api.h>
#include <openssl/mem.h>
#include <openssl/nid.h>

#include "backend/evp_pkey.h"
#include "boundary/operations/mlkem.h"

static int awslc_prov_mlkem_nid(AWSLC_PROV_MLKEM_VARIANT variant) {
  switch (variant) {
    case AWSLC_PROV_MLKEM_512:
      return NID_MLKEM512;
    case AWSLC_PROV_MLKEM_768:
      return NID_MLKEM768;
    case AWSLC_PROV_MLKEM_1024:
      return NID_MLKEM1024;
    case AWSLC_PROV_MLKEM_VARIANT_COUNT:
      break;
  }
  return NID_undef;
}

// A KEM context for |variant| with no key, or NULL.
static EVP_PKEY_CTX *awslc_prov_mlkem_ctx(AWSLC_PROV_MLKEM_VARIANT variant) {
  const int nid = awslc_prov_mlkem_nid(variant);
  EVP_PKEY_CTX *ctx = NULL;

  if (nid == NID_undef) {
    OPENSSL_PUT_ERROR(EVP, EVP_R_UNSUPPORTED_ALGORITHM);
    return NULL;
  }
  ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_KEM, NULL);
  if (ctx == NULL || !EVP_PKEY_CTX_kem_set_params(ctx, nid)) {
    EVP_PKEY_CTX_free(ctx);
    return NULL;
  }
  return ctx;
}

size_t awslc_prov_be_mlkem_ciphertext_len(AWSLC_PROV_MLKEM_VARIANT variant) {
  EVP_PKEY_CTX *ctx = awslc_prov_mlkem_ctx(variant);
  size_t ciphertext_len = 0;
  size_t shared_secret_len = 0;

  if (ctx == NULL || !EVP_PKEY_encapsulate(ctx, NULL, &ciphertext_len, NULL,
                                           &shared_secret_len)) {
    ciphertext_len = 0;
  }
  EVP_PKEY_CTX_free(ctx);
  return ciphertext_len;
}

void *awslc_prov_be_mlkem_new_private(AWSLC_PROV_MLKEM_VARIANT variant,
                                      const unsigned char *seed,
                                      size_t seed_len,
                                      const unsigned char *priv,
                                      size_t priv_len) {
  const int nid = awslc_prov_mlkem_nid(variant);

  if (nid == NID_undef) {
    OPENSSL_PUT_ERROR(EVP, EVP_R_UNSUPPORTED_ALGORITHM);
    return NULL;
  }
  return awslc_prov_pkey_from_seed_or_expanded(nid, seed, seed_len, priv,
                                               priv_len);
}

void *awslc_prov_be_mlkem_new_public(AWSLC_PROV_MLKEM_VARIANT variant,
                                     const unsigned char *pub, size_t pub_len) {
  const int nid = awslc_prov_mlkem_nid(variant);

  if (nid == NID_undef) {
    OPENSSL_PUT_ERROR(EVP, EVP_R_UNSUPPORTED_ALGORITHM);
    return NULL;
  }
  // AWS-LC's constructor checks only the length; the public check runs the
  // FIPS 203 section 7.2 modulus check.
  EVP_PKEY *pkey = EVP_PKEY_kem_new_raw_public_key(nid, pub, pub_len);
  if (pkey != NULL && !awslc_prov_be_mlkem_check(pkey, 0)) {
    EVP_PKEY_free(pkey);
    return NULL;
  }
  return pkey;
}

void *awslc_prov_be_mlkem_new_public_copy(const void *key) {
  const EVP_PKEY *pkey = (const EVP_PKEY *)key;
  uint8_t *pub = NULL;
  size_t pub_len = 0;
  EVP_PKEY *copy = NULL;

  if (pkey == NULL || !EVP_PKEY_get_raw_public_key(pkey, NULL, &pub_len)) {
    return NULL;
  }
  pub = OPENSSL_malloc(pub_len);
  if (pub != NULL && EVP_PKEY_get_raw_public_key(pkey, pub, &pub_len)) {
    copy = EVP_PKEY_kem_new_raw_public_key(EVP_PKEY_kem_get_type(pkey), pub,
                                           pub_len);
  }
  OPENSSL_free(pub);
  return copy;
}

void *awslc_prov_be_mlkem_generate(AWSLC_PROV_MLKEM_VARIANT variant,
                                   const unsigned char *seed, size_t seed_len) {
  EVP_PKEY_CTX *ctx = awslc_prov_mlkem_ctx(variant);
  EVP_PKEY *pkey = NULL;
  int ok = ctx != NULL && EVP_PKEY_keygen_init(ctx);

  if (ok && seed != NULL) {
    ok = EVP_PKEY_keygen_deterministic(ctx, &pkey, seed, &seed_len);
  } else if (ok) {
    ok = EVP_PKEY_keygen(ctx, &pkey);
  }
  EVP_PKEY_CTX_free(ctx);
  if (!ok) {
    EVP_PKEY_free(pkey);
    return NULL;
  }
  return pkey;
}

int awslc_prov_be_mlkem_check(const void *key, int include_private) {
  EVP_PKEY_CTX *ctx = NULL;
  int ok = 0;

  if (key == NULL) {
    return 0;
  }
  ctx = EVP_PKEY_CTX_new((EVP_PKEY *)key, NULL);
  if (ctx != NULL) {
    ok = include_private ? EVP_PKEY_check(ctx) : EVP_PKEY_public_check(ctx);
  }
  EVP_PKEY_CTX_free(ctx);
  return ok == 1;
}
