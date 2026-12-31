// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/params.h>

#include <string.h>

#include "boundary.h"
#include "boundary/evp_pkey.h"
#include "frontend/evp_pkey.h"
#include "frontend/param_names.h"
#include "frontend/provider.h"
#include "frontend/utils.h"

static const OSSL_PARAM awslc_prov_pkey_gen_gettable[] = {
    OSSL_PARAM_int(OSSL_PKEY_PARAM_FIPS_APPROVED_INDICATOR, NULL),
    OSSL_PARAM_END};

void *awslc_prov_pkey_new(void *provctx, const AWSLC_PROV_PKEY_INFO *info) {
  AWSLC_PROV_CTX *ctx = (AWSLC_PROV_CTX *)provctx;
  AWSLC_PROV_PKEY *key = NULL;
  AWSLC_PROV_CALL call;

  awslc_prov_call_begin(&call, ctx);
  key = awslc_prov_zalloc(sizeof(*key));
  if (!AWSLC_PROV_CALL_END(&call, key != NULL, info->name)) {
    return NULL;
  }
  key->provctx = ctx;
  key->info = info;
  return key;
}

void awslc_prov_pkey_free(void *keydata) {
  AWSLC_PROV_PKEY *key = (AWSLC_PROV_PKEY *)keydata;

  if (key == NULL) {
    return;
  }
  awslc_prov_be_pkey_free(key->pkey);
  awslc_prov_clear_free(key, sizeof(*key));
}

int awslc_prov_pkey_has(const void *keydata, int selection) {
  const AWSLC_PROV_PKEY *key = (const AWSLC_PROV_PKEY *)keydata;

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

int awslc_prov_pkey_match(const void *keydata1, const void *keydata2,
                          int selection) {
  const AWSLC_PROV_PKEY *key1 = (const AWSLC_PROV_PKEY *)keydata1;
  const AWSLC_PROV_PKEY *key2 = (const AWSLC_PROV_PKEY *)keydata2;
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
  awslc_prov_call_begin(&call, key1->provctx);
  const int equal = awslc_prov_be_pkey_public_equal(key1->pkey, key2->pkey);
  (void)AWSLC_PROV_CALL_END(&call, 1, NULL);
  return equal;
}

int awslc_prov_pkey_validate(const void *keydata, int selection,
                             int checktype) {
  const AWSLC_PROV_PKEY *key = (const AWSLC_PROV_PKEY *)keydata;
  AWSLC_PROV_CALL call;

  (void)checktype;
  if (key == NULL) {
    return 0;
  }
  if (!awslc_prov_pkey_has(key, selection)) {
    AWSLC_PROV_ERROR_RAISE(key->provctx, AWSLC_PROV_R_INVALID_PARAMETER,
                           key->info->name);
    return 0;
  }
  if ((selection & OSSL_KEYMGMT_SELECT_KEYPAIR) == 0) {
    return 1;
  }
  awslc_prov_call_begin(&call, key->provctx);
  const int ok = awslc_prov_be_pkey_check(
      key->info->type, key->pkey,
      (selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0);
  return AWSLC_PROV_CALL_END(&call, ok, key->info->name);
}

// Read the param |name| for an import, leaving |*data| NULL when it is absent.
static int awslc_prov_pkey_read(const AWSLC_PROV_PKEY *key,
                                const OSSL_PARAM params[], const char *name,
                                const unsigned char **data, size_t *len) {
  if (!awslc_prov_param_get_octets(
          key->provctx, OSSL_PARAM_locate_const(params, name), data, len)) {
    return 0;
  }
  // OpenSSL's ML-KEM and ML-DSA key managers take an empty value as an absent
  // one. Its X25519 and Ed25519 key managers refuse it, as AWS-LC then does.
  if (*len == 0 && key->info->seed_param != NULL) {
    *data = NULL;
  }
  return 1;
}

int awslc_prov_pkey_import(void *keydata, int selection,
                           const OSSL_PARAM params[]) {
  AWSLC_PROV_PKEY *key = (AWSLC_PROV_PKEY *)keydata;
  const unsigned char *seed = NULL;
  const unsigned char *priv = NULL;
  const unsigned char *pub = NULL;
  size_t seed_len = 0;
  size_t priv_len = 0;
  size_t pub_len = 0;
  void *pkey = NULL;
  AWSLC_PROV_CALL call;

  if (key == NULL) {
    return 0;
  }
  // Keys are never amended, and nothing but key material can be imported.
  if ((selection & OSSL_KEYMGMT_SELECT_KEYPAIR) == 0 || key->pkey != NULL) {
    AWSLC_PROV_ERROR_RAISE(key->provctx, AWSLC_PROV_R_INVALID_PARAMETER,
                           key->info->name);
    return 0;
  }
  if (((selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0 &&
       (!awslc_prov_pkey_read(key, params, key->info->seed_param, &seed,
                              &seed_len) ||
        !awslc_prov_pkey_read(key, params, OSSL_PKEY_PARAM_PRIV_KEY, &priv,
                              &priv_len))) ||
      !awslc_prov_pkey_read(key, params, OSSL_PKEY_PARAM_PUB_KEY, &pub,
                            &pub_len)) {
    return 0;
  }
  // A public key alone is accepted under a private selection: OpenSSL's hybrid
  // key managers import their halves that way.
  const int has_private = seed != NULL || priv != NULL;

  if (!has_private && pub == NULL) {
    AWSLC_PROV_ERROR_RAISE(key->provctx, AWSLC_PROV_R_INVALID_PARAMETER,
                           key->info->name);
    return 0;
  }
  awslc_prov_call_begin(&call, key->provctx);
  pkey = has_private
             ? awslc_prov_be_pkey_new_private(key->info->type, seed, seed_len,
                                              priv, priv_len)
             : awslc_prov_be_pkey_import_public(key->info->type, pub, pub_len);
  if (!AWSLC_PROV_CALL_END(&call, pkey != NULL, key->info->name)) {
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

static int awslc_prov_pkey_has_seed(const AWSLC_PROV_PKEY *key) {
  AWSLC_PROV_CALL call;

  if (key->info->seed_param == NULL || !key->has_private) {
    return 0;
  }
  awslc_prov_call_begin(&call, key->provctx);
  const int has = awslc_prov_be_pkey_has_seed(key->pkey);
  (void)AWSLC_PROV_CALL_END(&call, 1, NULL);
  return has;
}

int awslc_prov_pkey_export(void *keydata, int selection,
                           OSSL_CALLBACK *callback, void *cbarg) {
  const AWSLC_PROV_PKEY *key = (const AWSLC_PROV_PKEY *)keydata;

  if (key == NULL) {
    return 0;
  }
  if ((selection & OSSL_KEYMGMT_SELECT_KEYPAIR) == 0 || key->pkey == NULL ||
      callback == NULL) {
    AWSLC_PROV_ERROR_RAISE(key->provctx, AWSLC_PROV_R_INVALID_PARAMETER,
                           key->info->name);
    return 0;
  }

  const AWSLC_PROV_PARAM_OCTETS seed = {key->info->seed_param,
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

  if ((selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0 && key->has_private) {
    if (awslc_prov_pkey_has_seed(key)) {
      ok = awslc_prov_param_encode_octets(key->provctx, &seed, &params[count++],
                                          &seed_buf, &seed_size);
    }
    ok =
        ok && awslc_prov_param_encode_octets(
                  key->provctx, &priv, &params[count++], &priv_buf, &priv_size);
  }
  if ((selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) != 0) {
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

// Answer |name|, if requested, with what |write| produces from |key|.
static int awslc_prov_pkey_answer(const AWSLC_PROV_PKEY *key,
                                  OSSL_PARAM params[], const char *name,
                                  AWSLC_PROV_OCTETS_WRITE write) {
  const AWSLC_PROV_PARAM_OCTETS octets = {name, write, key->pkey};

  return awslc_prov_param_set_octets(key->provctx, params, &octets);
}

// Key material the key lacks goes unanswered.
static int awslc_prov_pkey_get_params(const AWSLC_PROV_PKEY *key,
                                      OSSL_PARAM params[]) {
  const AWSLC_PROV_PKEY_INFO *info = key->info;

  if (!awslc_prov_param_set_int(key->provctx, params, OSSL_PKEY_PARAM_BITS,
                                info->bits) ||
      !awslc_prov_param_set_int(key->provctx, params,
                                OSSL_PKEY_PARAM_SECURITY_BITS,
                                info->security_bits) ||
      !awslc_prov_param_set_int(key->provctx, params,
                                OSSL_PKEY_PARAM_SECURITY_CATEGORY,
                                info->security_category) ||
      !awslc_prov_param_set_int(key->provctx, params, OSSL_PKEY_PARAM_MAX_SIZE,
                                info->max_size)) {
    return 0;
  }
  if (key->pkey != NULL &&
      !awslc_prov_pkey_answer(key, params, OSSL_PKEY_PARAM_PUB_KEY,
                              awslc_prov_be_pkey_get_public)) {
    return 0;
  }
  if (key->has_private &&
      !awslc_prov_pkey_answer(key, params, OSSL_PKEY_PARAM_PRIV_KEY,
                              awslc_prov_be_pkey_get_private)) {
    return 0;
  }
  return !awslc_prov_pkey_has_seed(key) ||
         awslc_prov_pkey_answer(key, params, info->seed_param,
                                awslc_prov_be_pkey_get_seed);
}

int awslc_prov_pkey_exchange_get_params(void *keydata, OSSL_PARAM params[]) {
  const AWSLC_PROV_PKEY *key = (const AWSLC_PROV_PKEY *)keydata;

  return key != NULL && awslc_prov_pkey_get_params(key, params) &&
         (key->pkey == NULL ||
          awslc_prov_pkey_answer(key, params,
                                 OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY,
                                 awslc_prov_be_pkey_get_public));
}

int awslc_prov_pkey_signature_get_params(void *keydata, OSSL_PARAM params[]) {
  const AWSLC_PROV_PKEY *key = (const AWSLC_PROV_PKEY *)keydata;

  return key != NULL && awslc_prov_pkey_get_params(key, params) &&
         awslc_prov_param_set_utf8_string(key->provctx, params,
                                          OSSL_PKEY_PARAM_MANDATORY_DIGEST, "");
}

int awslc_prov_pkey_set_public(AWSLC_PROV_PKEY *key, const OSSL_PARAM *p) {
  const unsigned char *pub = NULL;
  size_t pub_len = 0;
  void *pkey = NULL;
  AWSLC_PROV_CALL call;

  if (!awslc_prov_param_get_octets(key->provctx, p, &pub, &pub_len)) {
    return 0;
  }
  awslc_prov_call_begin(&call, key->provctx);
  pkey = awslc_prov_be_pkey_new_public(key->info->type, pub, pub_len);
  if (!AWSLC_PROV_CALL_END(&call, pkey != NULL, key->info->name)) {
    return 0;
  }
  awslc_prov_be_pkey_free(key->pkey);
  key->pkey = pkey;
  key->has_private = 0;
  return 1;
}

void *awslc_prov_pkey_dup(const void *keydata, int selection) {
  const AWSLC_PROV_PKEY *key = (const AWSLC_PROV_PKEY *)keydata;
  AWSLC_PROV_PKEY *duplicate = NULL;
  AWSLC_PROV_CALL call;

  if (key == NULL) {
    return NULL;
  }
  duplicate = awslc_prov_pkey_new(key->provctx, key->info);
  if (!key->has_private) {
    selection &= ~OSSL_KEYMGMT_SELECT_PRIVATE_KEY;
  }
  if (duplicate == NULL || key->pkey == NULL ||
      (selection & OSSL_KEYMGMT_SELECT_KEYPAIR) == 0) {
    return duplicate;
  }

  awslc_prov_call_begin(&call, key->provctx);
  // An AWS-LC key is never mutated, so a duplicate shares it unless that would
  // carry a private half the selection leaves out.
  if ((selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0 || !key->has_private) {
    awslc_prov_be_pkey_up_ref(key->pkey);
    duplicate->pkey = key->pkey;
    duplicate->has_private = key->has_private;
  } else {
    duplicate->pkey =
        awslc_prov_be_pkey_new_public_copy(key->info->type, key->pkey);
  }
  if (!AWSLC_PROV_CALL_END(&call, duplicate->pkey != NULL, key->info->name)) {
    awslc_prov_pkey_free(duplicate);
    return NULL;
  }
  return duplicate;
}

void awslc_prov_pkey_gen_clear_seed(AWSLC_PROV_PKEY_GEN_CTX *gctx) {
  awslc_prov_cleanse(gctx->seed, sizeof(gctx->seed));
  gctx->has_seed = 0;
}

int awslc_prov_pkey_gen_set_params(void *genctx, const OSSL_PARAM params[]) {
  AWSLC_PROV_PKEY_GEN_CTX *gctx = (AWSLC_PROV_PKEY_GEN_CTX *)genctx;
  const OSSL_PARAM *p = NULL;
  const unsigned char *seed = NULL;
  size_t seed_len = 0;

  if (gctx == NULL) {
    return 0;
  }
  p = OSSL_PARAM_locate_const(params, gctx->info->seed_param);
  if (p == NULL) {
    return 1;
  }
  awslc_prov_pkey_gen_clear_seed(gctx);
  if (!awslc_prov_param_get_octets(gctx->provctx, p, &seed, &seed_len)) {
    return 0;
  }
  if (seed_len != gctx->info->seed_len) {
    AWSLC_PROV_ERROR_RAISE(gctx->provctx, AWSLC_PROV_R_INVALID_PARAMETER,
                           p->key);
    return 0;
  }
  memcpy(gctx->seed, seed, seed_len);
  gctx->has_seed = 1;
  return 1;
}

void awslc_prov_pkey_gen_cleanup(void *genctx) {
  awslc_prov_clear_free(genctx, sizeof(AWSLC_PROV_PKEY_GEN_CTX));
}

void *awslc_prov_pkey_gen_init(void *provctx, int selection,
                               const OSSL_PARAM params[],
                               const AWSLC_PROV_PKEY_INFO *info) {
  AWSLC_PROV_CTX *ctx = (AWSLC_PROV_CTX *)provctx;
  AWSLC_PROV_PKEY_GEN_CTX *gctx = NULL;
  AWSLC_PROV_CALL call;

  awslc_prov_call_begin(&call, ctx);
  gctx = awslc_prov_zalloc(sizeof(*gctx));
  if (!AWSLC_PROV_CALL_END(&call, gctx != NULL, info->name)) {
    return NULL;
  }
  gctx->provctx = ctx;
  gctx->info = info;
  gctx->selection = selection;
  gctx->fips_approved = info->approves_keygen && awslc_prov_ctx_is_fips(ctx);
  if (!awslc_prov_pkey_gen_set_params(gctx, params)) {
    awslc_prov_pkey_gen_cleanup(gctx);
    return NULL;
  }
  return gctx;
}

int awslc_prov_pkey_gen_get_params(void *genctx, OSSL_PARAM params[]) {
  const AWSLC_PROV_PKEY_GEN_CTX *gctx = (const AWSLC_PROV_PKEY_GEN_CTX *)genctx;

  return gctx != NULL &&
         awslc_prov_param_set_int(gctx->provctx, params,
                                  OSSL_PKEY_PARAM_FIPS_APPROVED_INDICATOR,
                                  gctx->fips_approved);
}

const OSSL_PARAM *awslc_prov_pkey_gen_gettable_params(void *genctx,
                                                      void *provctx) {
  (void)genctx;
  (void)provctx;
  return awslc_prov_pkey_gen_gettable;
}

void *awslc_prov_pkey_gen(void *genctx, OSSL_CALLBACK *callback, void *cbarg) {
  AWSLC_PROV_PKEY_GEN_CTX *gctx = (AWSLC_PROV_PKEY_GEN_CTX *)genctx;
  AWSLC_PROV_PKEY *key = NULL;
  AWSLC_PROV_CALL call;
  int ok = 0;

  (void)callback;
  (void)cbarg;
  if (gctx == NULL) {
    return NULL;
  }
  key = awslc_prov_pkey_new(gctx->provctx, gctx->info);
  if (key == NULL || (gctx->selection & OSSL_KEYMGMT_SELECT_KEYPAIR) == 0) {
    return key;
  }

  awslc_prov_call_begin(&call, gctx->provctx);
  key->pkey = gctx->has_seed ? awslc_prov_be_pkey_new_private(
                                   gctx->info->type, gctx->seed,
                                   gctx->info->seed_len, NULL, 0)
                             : awslc_prov_be_pkey_generate(gctx->info->type);
  key->has_private = key->pkey != NULL;
  gctx->fips_approved =
      key->pkey != NULL && awslc_prov_ctx_is_fips(gctx->provctx);
  // A key from a caller's seed is reported unapproved: AWS-LC gives no verdict
  // on it, but the hashing inside moves the indicator, so asking AWS-LC would
  // wrongly read approved.
  if (gctx->has_seed || !gctx->info->approves_keygen) {
    ok = AWSLC_PROV_CALL_END_UNAPPROVED(
        &call, key->pkey != NULL, gctx->info->name,
        AWSLC_PROV_KEYGEN_OPERATION_DESCRIPTION, &gctx->fips_approved);
  } else {
    ok = AWSLC_PROV_CALL_END_CHECK_APPROVED(
        &call, key->pkey != NULL, gctx->info->name,
        AWSLC_PROV_KEYGEN_OPERATION_DESCRIPTION, &gctx->fips_approved);
  }
  if (!ok) {
    awslc_prov_pkey_free(key);
    return NULL;
  }
  return key;
}

void *awslc_prov_pkey_newctx(void *provctx, const char *name, size_t size) {
  AWSLC_PROV_PKEY_CTX *ctx = NULL;
  AWSLC_PROV_CALL call;

  awslc_prov_call_begin(&call, provctx);
  ctx = awslc_prov_zalloc(size);
  if (!AWSLC_PROV_CALL_END(&call, ctx != NULL, name)) {
    return NULL;
  }
  ctx->provctx = (AWSLC_PROV_CTX *)provctx;
  ctx->name = name;
  ctx->size = size;
  return ctx;
}

void awslc_prov_pkey_freectx(void *vctx) {
  AWSLC_PROV_PKEY_CTX *ctx = (AWSLC_PROV_PKEY_CTX *)vctx;

  if (ctx == NULL) {
    return;
  }
  awslc_prov_be_pkey_free(ctx->pkey);
  awslc_prov_be_pkey_free(ctx->peer);
  awslc_prov_clear_free(ctx, ctx->size);
}

void *awslc_prov_pkey_dupctx(void *vctx) {
  const AWSLC_PROV_PKEY_CTX *ctx = (const AWSLC_PROV_PKEY_CTX *)vctx;
  AWSLC_PROV_PKEY_CTX *copy = NULL;

  if (ctx == NULL) {
    return NULL;
  }
  copy = awslc_prov_pkey_newctx(ctx->provctx, ctx->name, ctx->size);
  if (copy == NULL) {
    return NULL;
  }
  memcpy(copy, ctx, ctx->size);
  awslc_prov_be_pkey_up_ref(copy->pkey);
  awslc_prov_be_pkey_up_ref(copy->peer);
  return copy;
}

int awslc_prov_pkey_hold(AWSLC_PROV_PKEY_CTX *ctx, void **held,
                         const void *keydata) {
  const AWSLC_PROV_PKEY *key = (const AWSLC_PROV_PKEY *)keydata;

  if (key == NULL || key->pkey == NULL) {
    AWSLC_PROV_ERROR_RAISE(ctx->provctx, AWSLC_PROV_R_INVALID_PARAMETER,
                           ctx->name);
    return 0;
  }
  awslc_prov_be_pkey_up_ref(key->pkey);
  awslc_prov_be_pkey_free(*held);
  *held = key->pkey;
  ctx->name = key->info->name;
  return 1;
}
