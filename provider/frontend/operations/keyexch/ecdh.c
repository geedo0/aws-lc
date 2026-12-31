// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

// Front side: the ECDH key exchange's dispatch slots, over keydata from the EC
// key manager.

#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/params.h>

#include <string.h>

#include "boundary.h"
#include "boundary/operations/ec.h"
#include "boundary/utils.h"
#include "frontend/operations/ec.h"
#include "frontend/operations/kdfs/kdfs.h"
#include "frontend/provider.h"
#include "frontend/utils.h"

#define AWSLC_PROV_ECDH_NAME "ECDH"

typedef struct {
  AWSLC_PROV_CTX *provctx;
  // An AWS-LC EVP_PKEY_CTX holding the own key, and the peer's once it is set.
  void *ecdh;
  // -1 until set, which is the key's own mode. AWS-LC has no such flag, so the
  // key's mode is 0, and every curve here has cofactor 1, where the mode
  // cannot change the shared secret.
  int cofactor_mode;
  // The X9.63 KDF's inputs, used only when |kdf_x963|. Init turns the KDF off
  // and keeps the inputs, as default's does.
  int kdf_x963;
  const char *kdf_digest;
  size_t kdf_outlen;
  AWSLC_PROV_KDF_INPUT kdf_ukm;
  int fips_approved;
} AWSLC_PROV_ECDH_CTX;

// OSSL_EXCHANGE_PARAM_KDF_DIGEST_PROPS is accepted and ignored: the digests are
// AWS-LC's own, so there is nothing to fetch.
static const OSSL_PARAM awslc_prov_ecdh_settable[] = {
    OSSL_PARAM_int(OSSL_EXCHANGE_PARAM_EC_ECDH_COFACTOR_MODE, NULL),
    OSSL_PARAM_utf8_string(OSSL_EXCHANGE_PARAM_KDF_TYPE, NULL, 0),
    OSSL_PARAM_utf8_string(OSSL_EXCHANGE_PARAM_KDF_DIGEST, NULL, 0),
    OSSL_PARAM_utf8_string(OSSL_EXCHANGE_PARAM_KDF_DIGEST_PROPS, NULL, 0),
    OSSL_PARAM_size_t(OSSL_EXCHANGE_PARAM_KDF_OUTLEN, NULL),
    OSSL_PARAM_octet_string(OSSL_EXCHANGE_PARAM_KDF_UKM, NULL, 0),
    OSSL_PARAM_END};

static const OSSL_PARAM awslc_prov_ecdh_gettable[] = {
    OSSL_PARAM_int(OSSL_EXCHANGE_PARAM_EC_ECDH_COFACTOR_MODE, NULL),
    OSSL_PARAM_utf8_string(OSSL_EXCHANGE_PARAM_KDF_TYPE, NULL, 0),
    OSSL_PARAM_utf8_string(OSSL_EXCHANGE_PARAM_KDF_DIGEST, NULL, 0),
    OSSL_PARAM_size_t(OSSL_EXCHANGE_PARAM_KDF_OUTLEN, NULL),
    OSSL_PARAM_DEFN(OSSL_EXCHANGE_PARAM_KDF_UKM, OSSL_PARAM_OCTET_PTR, NULL, 0),
    OSSL_PARAM_int(OSSL_EXCHANGE_PARAM_FIPS_APPROVED_INDICATOR, NULL),
    OSSL_PARAM_END};

static OSSL_FUNC_keyexch_newctx_fn awslc_prov_ecdh_newctx;
static OSSL_FUNC_keyexch_freectx_fn awslc_prov_ecdh_freectx;
static OSSL_FUNC_keyexch_dupctx_fn awslc_prov_ecdh_dupctx;
static OSSL_FUNC_keyexch_init_fn awslc_prov_ecdh_init;
static OSSL_FUNC_keyexch_set_peer_fn awslc_prov_ecdh_set_peer;
static OSSL_FUNC_keyexch_derive_fn awslc_prov_ecdh_derive;
static OSSL_FUNC_keyexch_get_ctx_params_fn awslc_prov_ecdh_get_ctx_params;
static OSSL_FUNC_keyexch_gettable_ctx_params_fn
    awslc_prov_ecdh_gettable_ctx_params;
static OSSL_FUNC_keyexch_set_ctx_params_fn awslc_prov_ecdh_set_ctx_params;
static OSSL_FUNC_keyexch_settable_ctx_params_fn
    awslc_prov_ecdh_settable_ctx_params;

static void *awslc_prov_ecdh_newctx(void *provctx) {
  AWSLC_PROV_ECDH_CTX *ctx = NULL;
  AWSLC_PROV_CALL call;

  awslc_prov_call_begin(&call, provctx);
  ctx = awslc_prov_zalloc(sizeof(*ctx));
  if (!AWSLC_PROV_CALL_END(&call, ctx != NULL, AWSLC_PROV_ECDH_NAME)) {
    return NULL;
  }
  ctx->provctx = (AWSLC_PROV_CTX *)provctx;
  ctx->cofactor_mode = -1;
  return ctx;
}

static void awslc_prov_ecdh_freectx(void *vctx) {
  AWSLC_PROV_ECDH_CTX *ctx = (AWSLC_PROV_ECDH_CTX *)vctx;

  if (ctx == NULL) {
    return;
  }
  awslc_prov_be_ecdh_free(ctx->ecdh);
  awslc_prov_kdf_input_clear(&ctx->kdf_ukm);
  awslc_prov_clear_free(ctx, sizeof(*ctx));
}

static void *awslc_prov_ecdh_dupctx(void *vctx) {
  const AWSLC_PROV_ECDH_CTX *ctx = (const AWSLC_PROV_ECDH_CTX *)vctx;
  AWSLC_PROV_ECDH_CTX *copy = NULL;
  AWSLC_PROV_CALL call;
  int ok = 0;

  if (ctx == NULL) {
    return NULL;
  }
  awslc_prov_call_begin(&call, ctx->provctx);
  copy = awslc_prov_zalloc(sizeof(*copy));
  if (copy != NULL) {
    *copy = *ctx;
    memset(&copy->kdf_ukm, 0, sizeof(copy->kdf_ukm));
    copy->ecdh = awslc_prov_be_ecdh_dup(ctx->ecdh);
    ok = ctx->ecdh == NULL || copy->ecdh != NULL;
  }
  if (!AWSLC_PROV_CALL_END(&call, ok, AWSLC_PROV_ECDH_NAME) ||
      !awslc_prov_kdf_input_dup(ctx->provctx, &copy->kdf_ukm, &ctx->kdf_ukm)) {
    awslc_prov_ecdh_freectx(copy);
    return NULL;
  }
  return copy;
}

// Copies before it frees, since the new value may point into the UKM that
// get_ctx_params handed out.
static int awslc_prov_ecdh_set_ukm(AWSLC_PROV_ECDH_CTX *ctx,
                                   const OSSL_PARAM params[]) {
  AWSLC_PROV_KDF_INPUT ukm = {NULL, 0};

  if (OSSL_PARAM_locate_const(params, OSSL_EXCHANGE_PARAM_KDF_UKM) == NULL) {
    return 1;
  }
  if (!awslc_prov_kdf_input_set(ctx->provctx, params,
                                OSSL_EXCHANGE_PARAM_KDF_UKM, &ukm)) {
    return 0;
  }
  awslc_prov_kdf_input_clear(&ctx->kdf_ukm);
  ctx->kdf_ukm = ukm;
  return 1;
}

static int awslc_prov_ecdh_set_ctx_params(void *vctx,
                                          const OSSL_PARAM params[]) {
  AWSLC_PROV_ECDH_CTX *ctx = (AWSLC_PROV_ECDH_CTX *)vctx;
  const OSSL_PARAM *p = NULL;

  if (ctx == NULL) {
    return 0;
  }
  p = OSSL_PARAM_locate_const(params,
                              OSSL_EXCHANGE_PARAM_EC_ECDH_COFACTOR_MODE);
  if (p != NULL) {
    int mode = 0;

    if (!OSSL_PARAM_get_int(p, &mode) || mode < -1 || mode > 1) {
      AWSLC_PROV_ERROR_RAISE(ctx->provctx, AWSLC_PROV_R_INVALID_PARAMETER,
                             p->key);
      return 0;
    }
    ctx->cofactor_mode = mode;
  }
  p = OSSL_PARAM_locate_const(params, OSSL_EXCHANGE_PARAM_KDF_TYPE);
  if (p != NULL) {
    char name[64];

    if (!awslc_prov_param_get_utf8_string(p, name, sizeof(name)) ||
        (name[0] != '\0' && strcmp(name, OSSL_KDF_NAME_X963KDF) != 0)) {
      AWSLC_PROV_ERROR_RAISE(ctx->provctx, AWSLC_PROV_R_INVALID_PARAMETER,
                             p->key);
      return 0;
    }
    ctx->kdf_x963 = name[0] != '\0';
  }
  p = OSSL_PARAM_locate_const(params, OSSL_EXCHANGE_PARAM_KDF_OUTLEN);
  if (p != NULL && !OSSL_PARAM_get_size_t(p, &ctx->kdf_outlen)) {
    AWSLC_PROV_ERROR_RAISE(ctx->provctx, AWSLC_PROV_R_INVALID_PARAMETER,
                           p->key);
    return 0;
  }
  return awslc_prov_param_get_digest(
             ctx->provctx,
             OSSL_PARAM_locate_const(params, OSSL_EXCHANGE_PARAM_KDF_DIGEST),
             &ctx->kdf_digest) &&
         awslc_prov_ecdh_set_ukm(ctx, params);
}

static const OSSL_PARAM *awslc_prov_ecdh_settable_ctx_params(void *vctx,
                                                             void *provctx) {
  (void)vctx;
  (void)provctx;
  return awslc_prov_ecdh_settable;
}

static int awslc_prov_ecdh_get_ctx_params(void *vctx, OSSL_PARAM params[]) {
  const AWSLC_PROV_ECDH_CTX *ctx = (const AWSLC_PROV_ECDH_CTX *)vctx;
  OSSL_PARAM *p = NULL;

  if (ctx == NULL) {
    return 0;
  }
  p = OSSL_PARAM_locate(params, OSSL_EXCHANGE_PARAM_KDF_UKM);
  if (p != NULL &&
      !OSSL_PARAM_set_octet_ptr(p, ctx->kdf_ukm.data, ctx->kdf_ukm.len)) {
    AWSLC_PROV_ERROR_RAISE(ctx->provctx, AWSLC_PROV_R_INVALID_PARAMETER,
                           p->key);
    return 0;
  }
  return awslc_prov_param_set_int(
             ctx->provctx, params, OSSL_EXCHANGE_PARAM_EC_ECDH_COFACTOR_MODE,
             ctx->cofactor_mode == -1 ? 0 : ctx->cofactor_mode) &&
         awslc_prov_param_set_utf8_string(
             ctx->provctx, params, OSSL_EXCHANGE_PARAM_KDF_DIGEST,
             ctx->kdf_digest == NULL ? "" : ctx->kdf_digest) &&
         awslc_prov_param_set_size_t(ctx->provctx, params,
                                     OSSL_EXCHANGE_PARAM_KDF_OUTLEN,
                                     ctx->kdf_outlen) &&
         awslc_prov_param_set_utf8_string(
             ctx->provctx, params, OSSL_EXCHANGE_PARAM_KDF_TYPE,
             ctx->kdf_x963 ? OSSL_KDF_NAME_X963KDF : "") &&
         awslc_prov_param_set_int(ctx->provctx, params,
                                  OSSL_EXCHANGE_PARAM_FIPS_APPROVED_INDICATOR,
                                  ctx->fips_approved);
}

static const OSSL_PARAM *awslc_prov_ecdh_gettable_ctx_params(void *vctx,
                                                             void *provctx) {
  (void)vctx;
  (void)provctx;
  return awslc_prov_ecdh_gettable;
}

static int awslc_prov_ecdh_init(void *vctx, void *provkey,
                                const OSSL_PARAM params[]) {
  AWSLC_PROV_ECDH_CTX *ctx = (AWSLC_PROV_ECDH_CTX *)vctx;
  const AWSLC_PROV_EC_KEY *key = (const AWSLC_PROV_EC_KEY *)provkey;
  void *staged = NULL;
  AWSLC_PROV_CALL call;

  if (ctx == NULL) {
    return 0;
  }
  // A key with only its curve holds nothing for AWS-LC to derive with. A
  // public key alone is AWS-LC's to refuse, at the derive.
  if (key == NULL || key->ec == NULL) {
    AWSLC_PROV_ERROR_RAISE(ctx->provctx, AWSLC_PROV_R_INVALID_PARAMETER,
                           AWSLC_PROV_ECDH_NAME);
    return 0;
  }

  awslc_prov_call_begin(&call, ctx->provctx);
  staged = awslc_prov_be_ecdh_new(key->ec);
  if (!AWSLC_PROV_CALL_END(&call, staged != NULL, AWSLC_PROV_ECDH_NAME)) {
    awslc_prov_be_ecdh_free(staged);
    return 0;
  }
  awslc_prov_be_ecdh_free(ctx->ecdh);
  ctx->ecdh = staged;
  ctx->cofactor_mode = -1;
  ctx->kdf_x963 = 0;
  ctx->fips_approved = awslc_prov_ctx_is_fips(ctx->provctx);
  return awslc_prov_ecdh_set_ctx_params(ctx, params);
}

static int awslc_prov_ecdh_set_peer(void *vctx, void *provkey) {
  AWSLC_PROV_ECDH_CTX *ctx = (AWSLC_PROV_ECDH_CTX *)vctx;
  const AWSLC_PROV_EC_KEY *key = (const AWSLC_PROV_EC_KEY *)provkey;
  AWSLC_PROV_CALL call;
  int ok = 0;

  if (ctx == NULL) {
    return 0;
  }
  if (ctx->ecdh == NULL || key == NULL || key->ec == NULL) {
    AWSLC_PROV_ERROR_RAISE(ctx->provctx, AWSLC_PROV_R_INVALID_PARAMETER,
                           AWSLC_PROV_ECDH_NAME);
    return 0;
  }
  awslc_prov_call_begin(&call, ctx->provctx);
  ok = awslc_prov_be_ecdh_set_peer(ctx->ecdh, key->ec);
  return AWSLC_PROV_CALL_END(&call, ok, AWSLC_PROV_ECDH_NAME);
}

// The KDF's output is all or nothing, unlike a plain secret, which truncates.
static int awslc_prov_ecdh_derive_x963(AWSLC_PROV_ECDH_CTX *ctx,
                                       unsigned char *out, size_t *out_len,
                                       size_t out_size) {
  AWSLC_PROV_CALL call;
  int ok = 0;

  if (out == NULL) {
    *out_len = ctx->kdf_outlen;
    return 1;
  }
  if (ctx->kdf_digest == NULL) {
    AWSLC_PROV_ERROR_RAISE(ctx->provctx, AWSLC_PROV_R_INVALID_PARAMETER,
                           OSSL_EXCHANGE_PARAM_KDF_DIGEST);
    return 0;
  }
  if (out_size < ctx->kdf_outlen) {
    AWSLC_PROV_ERROR_RAISE(ctx->provctx, AWSLC_PROV_R_OUTPUT_BUFFER_TOO_SMALL,
                           AWSLC_PROV_ECDH_NAME);
    return 0;
  }
  awslc_prov_call_begin(&call, ctx->provctx);
  ok = awslc_prov_be_ecdh_derive_x963(ctx->ecdh, ctx->kdf_digest,
                                      ctx->kdf_ukm.data, ctx->kdf_ukm.len, out,
                                      ctx->kdf_outlen);
  // The ECDH inside moves AWS-LC's indicator, so asking it would answer for
  // the exchange and not for the KDF, which is never approved.
  ok = AWSLC_PROV_CALL_END_UNAPPROVED(&call, ok, AWSLC_PROV_ECDH_NAME,
                                      AWSLC_PROV_DERIVE_OPERATION_DESCRIPTION,
                                      &ctx->fips_approved);
  if (!ok) {
    awslc_prov_cleanse(out, ctx->kdf_outlen);
    return 0;
  }
  *out_len = ctx->kdf_outlen;
  return 1;
}

// A NULL |secret| asks for the size. AWS-LC truncates the secret to |outlen|,
// as OpenSSL's ECDH does.
static int awslc_prov_ecdh_derive(void *vctx, unsigned char *secret,
                                  size_t *secretlen, size_t outlen) {
  AWSLC_PROV_ECDH_CTX *ctx = (AWSLC_PROV_ECDH_CTX *)vctx;
  AWSLC_PROV_CALL call;
  int approved = 1;
  int ok = 0;

  if (ctx == NULL) {
    return 0;
  }
  if (ctx->ecdh == NULL || secretlen == NULL) {
    AWSLC_PROV_ERROR_RAISE(ctx->provctx, AWSLC_PROV_R_INVALID_PARAMETER,
                           AWSLC_PROV_ECDH_NAME);
    return 0;
  }
  if (ctx->kdf_x963) {
    return awslc_prov_ecdh_derive_x963(ctx, secret, secretlen, outlen);
  }
  awslc_prov_call_begin(&call, ctx->provctx);
  *secretlen = outlen;
  ok = awslc_prov_be_ecdh_derive(ctx->ecdh, secret, secretlen);
  if (secret == NULL) {
    return AWSLC_PROV_CALL_END(&call, ok, AWSLC_PROV_ECDH_NAME);
  }
  const int published = AWSLC_PROV_CALL_END_CHECK_APPROVED(
      &call, ok, AWSLC_PROV_ECDH_NAME, AWSLC_PROV_DERIVE_OPERATION_DESCRIPTION,
      &approved);
  ctx->fips_approved = ctx->fips_approved && approved;
  if (ok && !published) {
    awslc_prov_cleanse(secret, *secretlen);
  }
  return published;
}

const OSSL_DISPATCH awslc_prov_ecdh_keyexch_functions[] = {
    {OSSL_FUNC_KEYEXCH_NEWCTX, (void (*)(void))awslc_prov_ecdh_newctx},
    {OSSL_FUNC_KEYEXCH_INIT, (void (*)(void))awslc_prov_ecdh_init},
    {OSSL_FUNC_KEYEXCH_SET_PEER, (void (*)(void))awslc_prov_ecdh_set_peer},
    {OSSL_FUNC_KEYEXCH_DERIVE, (void (*)(void))awslc_prov_ecdh_derive},
    {OSSL_FUNC_KEYEXCH_FREECTX, (void (*)(void))awslc_prov_ecdh_freectx},
    {OSSL_FUNC_KEYEXCH_DUPCTX, (void (*)(void))awslc_prov_ecdh_dupctx},
    {OSSL_FUNC_KEYEXCH_GET_CTX_PARAMS,
     (void (*)(void))awslc_prov_ecdh_get_ctx_params},
    {OSSL_FUNC_KEYEXCH_GETTABLE_CTX_PARAMS,
     (void (*)(void))awslc_prov_ecdh_gettable_ctx_params},
    {OSSL_FUNC_KEYEXCH_SET_CTX_PARAMS,
     (void (*)(void))awslc_prov_ecdh_set_ctx_params},
    {OSSL_FUNC_KEYEXCH_SETTABLE_CTX_PARAMS,
     (void (*)(void))awslc_prov_ecdh_settable_ctx_params},
    OSSL_DISPATCH_END};
