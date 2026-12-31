// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

// Front side: the ML-DSA key managers' dispatch slots. AWS-LC validates every
// key when it is imported.

#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/params.h>

#include <string.h>

#include "boundary.h"
#include "boundary/evp_pkey.h"
#include "boundary/operations/mldsa.h"
#include "boundary/utils.h"
#include "frontend/operations/mldsa.h"
#include "frontend/provider.h"
#include "frontend/utils.h"

// The sizes OpenSSL reports for each FIPS 204 parameter set: the public key in
// bits, and the signature in bytes.
static const struct {
  const char *name;
  int bits;
  int security_bits;
  int max_size;
} awslc_prov_mldsa_variants[AWSLC_PROV_MLDSA_VARIANT_COUNT] = {
    [AWSLC_PROV_MLDSA_44] = {"ML-DSA-44", 10496, 128, 2420},
    [AWSLC_PROV_MLDSA_65] = {"ML-DSA-65", 15616, 192, 3309},
    [AWSLC_PROV_MLDSA_87] = {"ML-DSA-87", 20736, 256, 4627},
};

typedef struct {
  AWSLC_PROV_CTX *provctx;
  AWSLC_PROV_MLDSA_VARIANT variant;
  // A caller's seed, in effect for every key the context generates. Without
  // |has_seed| each key is random.
  unsigned char seed[AWSLC_PROV_MLDSA_SEED_LEN];
  int has_seed;
  int fips_approved;
} AWSLC_PROV_MLDSA_GEN_CTX;

static const OSSL_PARAM awslc_prov_mldsa_key_types[] = {
    OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_ML_DSA_SEED, NULL, 0),
    OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PRIV_KEY, NULL, 0),
    OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PUB_KEY, NULL, 0), OSSL_PARAM_END};

static const OSSL_PARAM awslc_prov_mldsa_gettable[] = {
    OSSL_PARAM_int(OSSL_PKEY_PARAM_BITS, NULL),
    OSSL_PARAM_int(OSSL_PKEY_PARAM_SECURITY_BITS, NULL),
    OSSL_PARAM_int(OSSL_PKEY_PARAM_MAX_SIZE, NULL),
    OSSL_PARAM_utf8_string(OSSL_PKEY_PARAM_MANDATORY_DIGEST, NULL, 0),
    OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_ML_DSA_SEED, NULL, 0),
    OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PRIV_KEY, NULL, 0),
    OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PUB_KEY, NULL, 0),
    OSSL_PARAM_END};

static const OSSL_PARAM awslc_prov_mldsa_gen_settable[] = {
    OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_ML_DSA_SEED, NULL, 0),
    OSSL_PARAM_END};

static const OSSL_PARAM awslc_prov_mldsa_gen_gettable[] = {
    OSSL_PARAM_int(OSSL_PKEY_PARAM_FIPS_APPROVED_INDICATOR, NULL),
    OSSL_PARAM_END};

static OSSL_FUNC_keymgmt_new_fn awslc_prov_mldsa_44_newdata;
static OSSL_FUNC_keymgmt_new_fn awslc_prov_mldsa_65_newdata;
static OSSL_FUNC_keymgmt_new_fn awslc_prov_mldsa_87_newdata;
static OSSL_FUNC_keymgmt_free_fn awslc_prov_mldsa_freedata;
static OSSL_FUNC_keymgmt_has_fn awslc_prov_mldsa_has;
static OSSL_FUNC_keymgmt_match_fn awslc_prov_mldsa_match;
static OSSL_FUNC_keymgmt_validate_fn awslc_prov_mldsa_validate;
static OSSL_FUNC_keymgmt_import_fn awslc_prov_mldsa_import;
static OSSL_FUNC_keymgmt_import_types_fn awslc_prov_mldsa_types;
static OSSL_FUNC_keymgmt_export_fn awslc_prov_mldsa_export;
static OSSL_FUNC_keymgmt_get_params_fn awslc_prov_mldsa_get_params;
static OSSL_FUNC_keymgmt_gettable_params_fn awslc_prov_mldsa_gettable_params;
static OSSL_FUNC_keymgmt_dup_fn awslc_prov_mldsa_dup;
static OSSL_FUNC_keymgmt_gen_init_fn awslc_prov_mldsa_44_gen_init;
static OSSL_FUNC_keymgmt_gen_init_fn awslc_prov_mldsa_65_gen_init;
static OSSL_FUNC_keymgmt_gen_init_fn awslc_prov_mldsa_87_gen_init;
static OSSL_FUNC_keymgmt_gen_set_params_fn awslc_prov_mldsa_gen_set_params;
static OSSL_FUNC_keymgmt_gen_settable_params_fn
    awslc_prov_mldsa_gen_settable_params;
static OSSL_FUNC_keymgmt_gen_get_params_fn awslc_prov_mldsa_gen_get_params;
static OSSL_FUNC_keymgmt_gen_gettable_params_fn
    awslc_prov_mldsa_gen_gettable_params;
static OSSL_FUNC_keymgmt_gen_fn awslc_prov_mldsa_gen;
static OSSL_FUNC_keymgmt_gen_cleanup_fn awslc_prov_mldsa_gen_cleanup;

const char *awslc_prov_mldsa_name(AWSLC_PROV_MLDSA_VARIANT variant) {
  return awslc_prov_mldsa_variants[variant].name;
}

static const char *awslc_prov_mldsa_key_name(const AWSLC_PROV_MLDSA_KEY *key) {
  return awslc_prov_mldsa_name(key->variant);
}

static AWSLC_PROV_MLDSA_KEY *awslc_prov_mldsa_key_new(
    AWSLC_PROV_CTX *provctx, AWSLC_PROV_MLDSA_VARIANT variant) {
  AWSLC_PROV_MLDSA_KEY *key = NULL;
  AWSLC_PROV_CALL call;

  awslc_prov_call_begin(&call, provctx);
  key = awslc_prov_zalloc(sizeof(*key));
  if (!AWSLC_PROV_CALL_END(&call, key != NULL,
                           awslc_prov_mldsa_name(variant))) {
    return NULL;
  }
  key->provctx = provctx;
  key->variant = variant;
  return key;
}

static void *awslc_prov_mldsa_44_newdata(void *provctx) {
  return awslc_prov_mldsa_key_new((AWSLC_PROV_CTX *)provctx,
                                  AWSLC_PROV_MLDSA_44);
}

static void *awslc_prov_mldsa_65_newdata(void *provctx) {
  return awslc_prov_mldsa_key_new((AWSLC_PROV_CTX *)provctx,
                                  AWSLC_PROV_MLDSA_65);
}

static void *awslc_prov_mldsa_87_newdata(void *provctx) {
  return awslc_prov_mldsa_key_new((AWSLC_PROV_CTX *)provctx,
                                  AWSLC_PROV_MLDSA_87);
}

static void awslc_prov_mldsa_freedata(void *keydata) {
  AWSLC_PROV_MLDSA_KEY *key = (AWSLC_PROV_MLDSA_KEY *)keydata;

  if (key == NULL) {
    return;
  }
  awslc_prov_be_pkey_free(key->pkey);
  awslc_prov_clear_free(key, sizeof(*key));
}

static int awslc_prov_mldsa_key_has_seed(const AWSLC_PROV_MLDSA_KEY *key) {
  AWSLC_PROV_CALL call;

  if (!key->has_private) {
    return 0;
  }
  awslc_prov_call_begin(&call, key->provctx);
  const int has = awslc_prov_be_pkey_has_seed(key->pkey);
  (void)AWSLC_PROV_CALL_END(&call, 1, NULL);
  return has;
}

static int awslc_prov_mldsa_has(const void *keydata, int selection) {
  const AWSLC_PROV_MLDSA_KEY *key = (const AWSLC_PROV_MLDSA_KEY *)keydata;

  if (key == NULL) {
    return 0;
  }
  switch (selection & OSSL_KEYMGMT_SELECT_KEYPAIR) {
    case 0:
      return 1;
    case OSSL_KEYMGMT_SELECT_PUBLIC_KEY:
      return key->pkey != NULL;
    default:
      return key->has_private;
  }
}

static int awslc_prov_mldsa_match(const void *keydata1, const void *keydata2,
                                  int selection) {
  const AWSLC_PROV_MLDSA_KEY *key1 = (const AWSLC_PROV_MLDSA_KEY *)keydata1;
  const AWSLC_PROV_MLDSA_KEY *key2 = (const AWSLC_PROV_MLDSA_KEY *)keydata2;
  AWSLC_PROV_CALL call;

  if (key1 == NULL || key2 == NULL) {
    return 0;
  }
  // The public key is the only key material compared, and two empty keys
  // agree.
  if ((selection & OSSL_KEYMGMT_SELECT_KEYPAIR) == 0 ||
      (key1->pkey == NULL && key2->pkey == NULL)) {
    return 1;
  }
  if (key1->pkey == NULL || key2->pkey == NULL) {
    return 0;
  }
  awslc_prov_call_begin(&call, key1->provctx);
  const int equal = awslc_prov_be_pkey_public_equal(key1->pkey, key2->pkey);
  (void)AWSLC_PROV_CALL_END(&call, 1, NULL);
  return equal;
}

static int awslc_prov_mldsa_validate(const void *keydata, int selection,
                                     int checktype) {
  const AWSLC_PROV_MLDSA_KEY *key = (const AWSLC_PROV_MLDSA_KEY *)keydata;
  AWSLC_PROV_CALL call;

  (void)checktype;
  if (key == NULL) {
    return 0;
  }
  if (!awslc_prov_mldsa_has(key, selection)) {
    AWSLC_PROV_ERROR_RAISE(key->provctx, AWSLC_PROV_R_INVALID_PARAMETER,
                           awslc_prov_mldsa_key_name(key));
    return 0;
  }
  // A public key of the right length, checked at import, is always valid.
  if ((selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) == 0) {
    return 1;
  }
  awslc_prov_call_begin(&call, key->provctx);
  const int ok = awslc_prov_be_mldsa_check_private(key->pkey);
  return AWSLC_PROV_CALL_END(&call, ok, awslc_prov_mldsa_key_name(key));
}

static int awslc_prov_mldsa_import(void *keydata, int selection,
                                   const OSSL_PARAM params[]) {
  AWSLC_PROV_MLDSA_KEY *key = (AWSLC_PROV_MLDSA_KEY *)keydata;
  const unsigned char *seed = NULL;
  const unsigned char *priv = NULL;
  const unsigned char *pub = NULL;
  size_t seed_len = 0;
  size_t priv_len = 0;
  size_t pub_len = 0;
  AWSLC_PROV_CALL call;

  if (key == NULL) {
    return 0;
  }
  // Keys are never amended, and nothing but key material can be imported.
  if ((selection & OSSL_KEYMGMT_SELECT_KEYPAIR) == 0 || key->pkey != NULL) {
    AWSLC_PROV_ERROR_RAISE(key->provctx, AWSLC_PROV_R_INVALID_PARAMETER,
                           awslc_prov_mldsa_key_name(key));
    return 0;
  }
  // A public key alone is accepted under a private selection, as OpenSSL's
  // default provider does.
  if (((selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0 &&
       (!awslc_prov_param_get_octets(
            key->provctx,
            OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_ML_DSA_SEED), &seed,
            &seed_len) ||
        !awslc_prov_param_get_octets(
            key->provctx,
            OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_PRIV_KEY), &priv,
            &priv_len))) ||
      !awslc_prov_param_get_octets(
          key->provctx,
          OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_PUB_KEY), &pub,
          &pub_len)) {
    return 0;
  }
  // An empty value counts as absent, as in OpenSSL's default provider.
  seed = seed_len == 0 ? NULL : seed;
  priv = priv_len == 0 ? NULL : priv;
  pub = pub_len == 0 ? NULL : pub;
  if (seed == NULL && priv == NULL && pub == NULL) {
    AWSLC_PROV_ERROR_RAISE(key->provctx, AWSLC_PROV_R_INVALID_PARAMETER,
                           awslc_prov_mldsa_key_name(key));
    return 0;
  }
  const int has_private = seed != NULL || priv != NULL;
  void *pkey = NULL;

  awslc_prov_call_begin(&call, key->provctx);
  if (has_private) {
    pkey = awslc_prov_be_mldsa_new_private(key->variant, seed, seed_len, priv,
                                           priv_len);
  } else {
    pkey = awslc_prov_be_mldsa_new_public(key->variant, pub, pub_len);
  }
  if (!AWSLC_PROV_CALL_END(&call, pkey != NULL,
                           awslc_prov_mldsa_key_name(key))) {
    return 0;
  }
  // AWS-LC derives the public key from the private key and takes no caller's
  // public key to compare, so the provider compares one supplied beside it.
  if (has_private && pub != NULL) {
    awslc_prov_call_begin(&call, key->provctx);
    const int same = awslc_prov_be_pkey_public_key_matches(pkey, pub, pub_len);
    (void)AWSLC_PROV_CALL_END(&call, 1, NULL);
    if (!same) {
      awslc_prov_be_pkey_free(pkey);
      AWSLC_PROV_ERROR_RAISE(key->provctx, AWSLC_PROV_R_INVALID_PARAMETER,
                             OSSL_PKEY_PARAM_PUB_KEY);
      return 0;
    }
  }
  key->pkey = pkey;
  key->has_private = has_private;
  return 1;
}

static const OSSL_PARAM *awslc_prov_mldsa_types(int selection) {
  if ((selection & OSSL_KEYMGMT_SELECT_KEYPAIR) != 0) {
    return awslc_prov_mldsa_key_types;
  }
  return NULL;
}

static int awslc_prov_mldsa_export(void *keydata, int selection,
                                   OSSL_CALLBACK *callback, void *cbarg) {
  const AWSLC_PROV_MLDSA_KEY *key = (const AWSLC_PROV_MLDSA_KEY *)keydata;

  if (key == NULL) {
    return 0;
  }
  const int with_private =
      (selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0 && key->has_private;
  const int with_public =
      (selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) != 0 && key->pkey != NULL;

  if ((!with_private && !with_public) || callback == NULL) {
    AWSLC_PROV_ERROR_RAISE(key->provctx, AWSLC_PROV_R_INVALID_PARAMETER,
                           awslc_prov_mldsa_key_name(key));
    return 0;
  }

  const AWSLC_PROV_PARAM_OCTETS seed = {OSSL_PKEY_PARAM_ML_DSA_SEED,
                                        awslc_prov_be_pkey_get_seed, key->pkey};
  const AWSLC_PROV_PARAM_OCTETS priv = {
      OSSL_PKEY_PARAM_PRIV_KEY, awslc_prov_be_pkey_get_private, key->pkey};
  const AWSLC_PROV_PARAM_OCTETS pub = {
      OSSL_PKEY_PARAM_PUB_KEY, awslc_prov_be_pkey_get_public, key->pkey};
  unsigned char *seed_buf = NULL, *priv_buf = NULL, *pub_buf = NULL;
  size_t seed_size = 0, priv_size = 0, pub_size = 0;
  OSSL_PARAM params[4];
  size_t count = 0;
  int ok = 1;

  if (with_private) {
    if (awslc_prov_mldsa_key_has_seed(key)) {
      ok = awslc_prov_param_encode_octets(key->provctx, &seed, &params[count++],
                                          &seed_buf, &seed_size);
    }
    ok =
        ok && awslc_prov_param_encode_octets(
                  key->provctx, &priv, &params[count++], &priv_buf, &priv_size);
  }
  if (with_public) {
    ok = ok && awslc_prov_param_encode_octets(
                   key->provctx, &pub, &params[count++], &pub_buf, &pub_size);
  }
  params[count] = OSSL_PARAM_construct_end();

  ok = ok && callback(params, cbarg);
  awslc_prov_clear_free(seed_buf, seed_size);
  awslc_prov_clear_free(priv_buf, priv_size);
  awslc_prov_clear_free(pub_buf, pub_size);
  return ok;
}

static int awslc_prov_mldsa_get_params(void *keydata, OSSL_PARAM params[]) {
  const AWSLC_PROV_MLDSA_KEY *key = (const AWSLC_PROV_MLDSA_KEY *)keydata;

  if (key == NULL) {
    return 0;
  }
  // The empty mandatory digest tells callers that would otherwise pick a
  // digest, such as CMS and the x509 command, to sign without one.
  if (!awslc_prov_param_set_int(key->provctx, params, OSSL_PKEY_PARAM_BITS,
                                awslc_prov_mldsa_variants[key->variant].bits) ||
      !awslc_prov_param_set_int(
          key->provctx, params, OSSL_PKEY_PARAM_MAX_SIZE,
          awslc_prov_mldsa_variants[key->variant].max_size) ||
      !awslc_prov_param_set_int(
          key->provctx, params, OSSL_PKEY_PARAM_SECURITY_BITS,
          awslc_prov_mldsa_variants[key->variant].security_bits) ||
      !awslc_prov_param_set_utf8_string(key->provctx, params,
                                        OSSL_PKEY_PARAM_MANDATORY_DIGEST, "")) {
    return 0;
  }
  // Key material the key lacks goes unanswered.
  if (key->pkey != NULL) {
    const AWSLC_PROV_PARAM_OCTETS pub = {
        OSSL_PKEY_PARAM_PUB_KEY, awslc_prov_be_pkey_get_public, key->pkey};

    if (!awslc_prov_param_set_octets(key->provctx, params, &pub)) {
      return 0;
    }
  }
  if (key->has_private) {
    const AWSLC_PROV_PARAM_OCTETS priv = {
        OSSL_PKEY_PARAM_PRIV_KEY, awslc_prov_be_pkey_get_private, key->pkey};
    const AWSLC_PROV_PARAM_OCTETS seed = {
        OSSL_PKEY_PARAM_ML_DSA_SEED, awslc_prov_be_pkey_get_seed, key->pkey};

    if (!awslc_prov_param_set_octets(key->provctx, params, &priv) ||
        (OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_ML_DSA_SEED) != NULL &&
         awslc_prov_mldsa_key_has_seed(key) &&
         !awslc_prov_param_set_octets(key->provctx, params, &seed))) {
      return 0;
    }
  }
  return 1;
}

static const OSSL_PARAM *awslc_prov_mldsa_gettable_params(void *provctx) {
  (void)provctx;
  return awslc_prov_mldsa_gettable;
}

static void *awslc_prov_mldsa_dup(const void *keydata, int selection) {
  const AWSLC_PROV_MLDSA_KEY *key = (const AWSLC_PROV_MLDSA_KEY *)keydata;
  AWSLC_PROV_MLDSA_KEY *duplicate = NULL;
  AWSLC_PROV_CALL call;

  if (key == NULL) {
    return NULL;
  }
  duplicate = awslc_prov_mldsa_key_new(key->provctx, key->variant);
  if (duplicate == NULL) {
    return NULL;
  }
  if (!key->has_private) {
    selection &= ~OSSL_KEYMGMT_SELECT_PRIVATE_KEY;
  }
  if (key->pkey == NULL || (selection & OSSL_KEYMGMT_SELECT_KEYPAIR) == 0) {
    return duplicate;
  }

  awslc_prov_call_begin(&call, key->provctx);
  // Keys are never mutated once built, so a private duplicate shares one, seed
  // included.
  if ((selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0) {
    duplicate->pkey = awslc_prov_be_pkey_up_ref(key->pkey) ? key->pkey : NULL;
    duplicate->has_private = 1;
  } else {
    duplicate->pkey = awslc_prov_be_mldsa_new_public_copy(key->pkey);
  }
  if (!AWSLC_PROV_CALL_END(&call, duplicate->pkey != NULL,
                           awslc_prov_mldsa_key_name(key))) {
    awslc_prov_mldsa_freedata(duplicate);
    return NULL;
  }
  return duplicate;
}

static int awslc_prov_mldsa_gen_set_params(void *genctx,
                                           const OSSL_PARAM params[]) {
  AWSLC_PROV_MLDSA_GEN_CTX *gctx = (AWSLC_PROV_MLDSA_GEN_CTX *)genctx;
  const OSSL_PARAM *p = NULL;
  const unsigned char *seed = NULL;
  size_t seed_len = 0;

  if (gctx == NULL) {
    return 0;
  }
  p = OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_ML_DSA_SEED);
  if (p == NULL) {
    return 1;
  }
  gctx->has_seed = 0;
  if (!awslc_prov_param_get_octets(gctx->provctx, p, &seed, &seed_len)) {
    return 0;
  }
  if (seed_len != sizeof(gctx->seed)) {
    AWSLC_PROV_ERROR_RAISE(gctx->provctx, AWSLC_PROV_R_INVALID_PARAMETER,
                           OSSL_PKEY_PARAM_ML_DSA_SEED);
    return 0;
  }
  memcpy(gctx->seed, seed, sizeof(gctx->seed));
  gctx->has_seed = 1;
  return 1;
}

static void awslc_prov_mldsa_gen_cleanup(void *genctx) {
  AWSLC_PROV_MLDSA_GEN_CTX *gctx = (AWSLC_PROV_MLDSA_GEN_CTX *)genctx;

  if (gctx == NULL) {
    return;
  }
  awslc_prov_clear_free(gctx, sizeof(*gctx));
}

static void *awslc_prov_mldsa_gen_init(void *provctx, int selection,
                                       const OSSL_PARAM params[],
                                       AWSLC_PROV_MLDSA_VARIANT variant) {
  AWSLC_PROV_CTX *ctx = (AWSLC_PROV_CTX *)provctx;
  AWSLC_PROV_MLDSA_GEN_CTX *gctx = NULL;
  AWSLC_PROV_CALL call;

  // Every selection generates a key pair, as OpenSSL's default provider does.
  (void)selection;
  awslc_prov_call_begin(&call, ctx);
  gctx = awslc_prov_zalloc(sizeof(*gctx));
  if (!AWSLC_PROV_CALL_END(&call, gctx != NULL,
                           awslc_prov_mldsa_name(variant))) {
    return NULL;
  }
  gctx->provctx = ctx;
  gctx->variant = variant;
  gctx->fips_approved = awslc_prov_ctx_is_fips(ctx);
  if (!awslc_prov_mldsa_gen_set_params(gctx, params)) {
    awslc_prov_mldsa_gen_cleanup(gctx);
    return NULL;
  }
  return gctx;
}

static void *awslc_prov_mldsa_44_gen_init(void *provctx, int selection,
                                          const OSSL_PARAM params[]) {
  return awslc_prov_mldsa_gen_init(provctx, selection, params,
                                   AWSLC_PROV_MLDSA_44);
}

static void *awslc_prov_mldsa_65_gen_init(void *provctx, int selection,
                                          const OSSL_PARAM params[]) {
  return awslc_prov_mldsa_gen_init(provctx, selection, params,
                                   AWSLC_PROV_MLDSA_65);
}

static void *awslc_prov_mldsa_87_gen_init(void *provctx, int selection,
                                          const OSSL_PARAM params[]) {
  return awslc_prov_mldsa_gen_init(provctx, selection, params,
                                   AWSLC_PROV_MLDSA_87);
}

static const OSSL_PARAM *awslc_prov_mldsa_gen_settable_params(void *genctx,
                                                              void *provctx) {
  (void)genctx;
  (void)provctx;
  return awslc_prov_mldsa_gen_settable;
}

static int awslc_prov_mldsa_gen_get_params(void *genctx, OSSL_PARAM params[]) {
  const AWSLC_PROV_MLDSA_GEN_CTX *gctx =
      (const AWSLC_PROV_MLDSA_GEN_CTX *)genctx;

  if (gctx == NULL) {
    return 0;
  }
  return awslc_prov_param_set_int(gctx->provctx, params,
                                  OSSL_PKEY_PARAM_FIPS_APPROVED_INDICATOR,
                                  gctx->fips_approved);
}

static const OSSL_PARAM *awslc_prov_mldsa_gen_gettable_params(void *genctx,
                                                              void *provctx) {
  (void)genctx;
  (void)provctx;
  return awslc_prov_mldsa_gen_gettable;
}

static void *awslc_prov_mldsa_gen(void *genctx, OSSL_CALLBACK *callback,
                                  void *cbarg) {
  AWSLC_PROV_MLDSA_GEN_CTX *gctx = (AWSLC_PROV_MLDSA_GEN_CTX *)genctx;
  AWSLC_PROV_MLDSA_KEY *key = NULL;
  AWSLC_PROV_CALL call;
  int ok = 0;

  (void)callback;
  (void)cbarg;
  if (gctx == NULL) {
    return NULL;
  }
  key = awslc_prov_mldsa_key_new(gctx->provctx, gctx->variant);
  if (key == NULL) {
    return NULL;
  }

  awslc_prov_call_begin(&call, gctx->provctx);
  key->pkey = gctx->has_seed
                  ? awslc_prov_be_mldsa_new_private(gctx->variant, gctx->seed,
                                                    sizeof(gctx->seed), NULL, 0)
                  : awslc_prov_be_mldsa_generate(gctx->variant);
  key->has_private = key->pkey != NULL;
  gctx->fips_approved =
      key->pkey != NULL && awslc_prov_ctx_is_fips(gctx->provctx);
  // A key from a caller's seed is reported unapproved: AWS-LC gives no verdict
  // on it, but the hashing inside moves the indicator, so asking AWS-LC would
  // wrongly read approved.
  if (gctx->has_seed) {
    ok = AWSLC_PROV_CALL_END_UNAPPROVED(
        &call, key->pkey != NULL, awslc_prov_mldsa_key_name(key),
        AWSLC_PROV_KEYGEN_OPERATION_DESCRIPTION, &gctx->fips_approved);
  } else {
    ok = AWSLC_PROV_CALL_END_CHECK_APPROVED(
        &call, key->pkey != NULL, awslc_prov_mldsa_key_name(key),
        AWSLC_PROV_KEYGEN_OPERATION_DESCRIPTION, &gctx->fips_approved);
  }
  if (!ok) {
    awslc_prov_mldsa_freedata(key);
    return NULL;
  }
  return key;
}

#define AWSLC_PROV_MLDSA_KEYMGMT_FUNCTIONS(bits)                               \
  const OSSL_DISPATCH awslc_prov_mldsa_##bits##_keymgmt_functions[] = {        \
      {OSSL_FUNC_KEYMGMT_NEW,                                                  \
       (void (*)(void))awslc_prov_mldsa_##bits##_newdata},                     \
      {OSSL_FUNC_KEYMGMT_FREE, (void (*)(void))awslc_prov_mldsa_freedata},     \
      {OSSL_FUNC_KEYMGMT_HAS, (void (*)(void))awslc_prov_mldsa_has},           \
      {OSSL_FUNC_KEYMGMT_MATCH, (void (*)(void))awslc_prov_mldsa_match},       \
      {OSSL_FUNC_KEYMGMT_VALIDATE, (void (*)(void))awslc_prov_mldsa_validate}, \
      {OSSL_FUNC_KEYMGMT_IMPORT, (void (*)(void))awslc_prov_mldsa_import},     \
      {OSSL_FUNC_KEYMGMT_IMPORT_TYPES,                                         \
       (void (*)(void))awslc_prov_mldsa_types},                                \
      {OSSL_FUNC_KEYMGMT_EXPORT, (void (*)(void))awslc_prov_mldsa_export},     \
      {OSSL_FUNC_KEYMGMT_EXPORT_TYPES,                                         \
       (void (*)(void))awslc_prov_mldsa_types},                                \
      {OSSL_FUNC_KEYMGMT_GET_PARAMS,                                           \
       (void (*)(void))awslc_prov_mldsa_get_params},                           \
      {OSSL_FUNC_KEYMGMT_GETTABLE_PARAMS,                                      \
       (void (*)(void))awslc_prov_mldsa_gettable_params},                      \
      {OSSL_FUNC_KEYMGMT_DUP, (void (*)(void))awslc_prov_mldsa_dup},           \
      {OSSL_FUNC_KEYMGMT_GEN_INIT,                                             \
       (void (*)(void))awslc_prov_mldsa_##bits##_gen_init},                    \
      {OSSL_FUNC_KEYMGMT_GEN_SET_PARAMS,                                       \
       (void (*)(void))awslc_prov_mldsa_gen_set_params},                       \
      {OSSL_FUNC_KEYMGMT_GEN_SETTABLE_PARAMS,                                  \
       (void (*)(void))awslc_prov_mldsa_gen_settable_params},                  \
      {OSSL_FUNC_KEYMGMT_GEN_GET_PARAMS,                                       \
       (void (*)(void))awslc_prov_mldsa_gen_get_params},                       \
      {OSSL_FUNC_KEYMGMT_GEN_GETTABLE_PARAMS,                                  \
       (void (*)(void))awslc_prov_mldsa_gen_gettable_params},                  \
      {OSSL_FUNC_KEYMGMT_GEN, (void (*)(void))awslc_prov_mldsa_gen},           \
      {OSSL_FUNC_KEYMGMT_GEN_CLEANUP,                                          \
       (void (*)(void))awslc_prov_mldsa_gen_cleanup},                          \
      OSSL_DISPATCH_END};

AWSLC_PROV_MLDSA_KEYMGMT_FUNCTIONS(44)
AWSLC_PROV_MLDSA_KEYMGMT_FUNCTIONS(65)
AWSLC_PROV_MLDSA_KEYMGMT_FUNCTIONS(87)
