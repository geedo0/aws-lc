// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

// Front side: the X25519 key exchange's dispatch slots.

#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/params.h>

#include "boundary.h"
#include "boundary/evp_pkey.h"
#include "boundary/operations/ecx.h"
#include "frontend/evp_pkey.h"
#include "frontend/operations/ecx.h"
#include "frontend/provider.h"
#include "frontend/utils.h"

typedef struct {
  AWSLC_PROV_CTX *provctx;
  // AWS-LC EVP_PKEYs this context holds its own references to.
  void *pkey;
  void *peer;
} AWSLC_PROV_X25519_KEYEXCH_CTX;

static const OSSL_PARAM awslc_prov_x25519_keyexch_gettable[] = {
    OSSL_PARAM_int(OSSL_EXCHANGE_PARAM_FIPS_APPROVED_INDICATOR, NULL),
    OSSL_PARAM_END};

static OSSL_FUNC_keyexch_newctx_fn awslc_prov_x25519_keyexch_newctx;
static OSSL_FUNC_keyexch_freectx_fn awslc_prov_x25519_keyexch_freectx;
static OSSL_FUNC_keyexch_dupctx_fn awslc_prov_x25519_keyexch_dupctx;
static OSSL_FUNC_keyexch_init_fn awslc_prov_x25519_keyexch_init;
static OSSL_FUNC_keyexch_set_peer_fn awslc_prov_x25519_keyexch_set_peer;
static OSSL_FUNC_keyexch_derive_fn awslc_prov_x25519_keyexch_derive;
static OSSL_FUNC_keyexch_get_ctx_params_fn
    awslc_prov_x25519_keyexch_get_ctx_params;
static OSSL_FUNC_keyexch_gettable_ctx_params_fn
    awslc_prov_x25519_keyexch_gettable_ctx_params;

static void *awslc_prov_x25519_keyexch_newctx(void *provctx) {
  AWSLC_PROV_X25519_KEYEXCH_CTX *ctx = NULL;
  AWSLC_PROV_CALL call;

  awslc_prov_call_begin(&call, provctx);
  ctx = awslc_prov_zalloc(sizeof(*ctx));
  if (!AWSLC_PROV_CALL_END(&call, ctx != NULL, AWSLC_PROV_X25519_NAME)) {
    return NULL;
  }
  ctx->provctx = (AWSLC_PROV_CTX *)provctx;
  return ctx;
}

static void awslc_prov_x25519_keyexch_freectx(void *vctx) {
  AWSLC_PROV_X25519_KEYEXCH_CTX *ctx = (AWSLC_PROV_X25519_KEYEXCH_CTX *)vctx;

  if (ctx == NULL) {
    return;
  }
  awslc_prov_be_pkey_free(ctx->pkey);
  awslc_prov_be_pkey_free(ctx->peer);
  awslc_prov_clear_free(ctx, sizeof(*ctx));
}

// Replace the reference |*held| with one to |keydata|'s key.
static int awslc_prov_x25519_keyexch_hold(
    const AWSLC_PROV_X25519_KEYEXCH_CTX *ctx, void **held,
    const void *keydata) {
  const AWSLC_PROV_PKEY *key = (const AWSLC_PROV_PKEY *)keydata;
  AWSLC_PROV_CALL call;

  if (key == NULL || key->pkey == NULL) {
    AWSLC_PROV_ERROR_RAISE(ctx->provctx, AWSLC_PROV_R_INVALID_PARAMETER,
                           AWSLC_PROV_X25519_NAME);
    return 0;
  }
  awslc_prov_call_begin(&call, ctx->provctx);
  const int ok = awslc_prov_be_pkey_up_ref(key->pkey);
  if (!AWSLC_PROV_CALL_END(&call, ok, AWSLC_PROV_X25519_NAME)) {
    return 0;
  }
  awslc_prov_be_pkey_free(*held);
  *held = key->pkey;
  return 1;
}

static void *awslc_prov_x25519_keyexch_dupctx(void *vctx) {
  const AWSLC_PROV_X25519_KEYEXCH_CTX *ctx =
      (const AWSLC_PROV_X25519_KEYEXCH_CTX *)vctx;
  AWSLC_PROV_X25519_KEYEXCH_CTX *duplicate = NULL;
  AWSLC_PROV_CALL call;

  if (ctx == NULL) {
    return NULL;
  }
  duplicate = (AWSLC_PROV_X25519_KEYEXCH_CTX *)awslc_prov_x25519_keyexch_newctx(
      ctx->provctx);
  if (duplicate == NULL) {
    return NULL;
  }
  awslc_prov_call_begin(&call, ctx->provctx);
  if (ctx->pkey != NULL && awslc_prov_be_pkey_up_ref(ctx->pkey)) {
    duplicate->pkey = ctx->pkey;
  }
  if (ctx->peer != NULL && awslc_prov_be_pkey_up_ref(ctx->peer)) {
    duplicate->peer = ctx->peer;
  }
  const int ok = duplicate->pkey == ctx->pkey && duplicate->peer == ctx->peer;
  if (!AWSLC_PROV_CALL_END(&call, ok, AWSLC_PROV_X25519_NAME)) {
    awslc_prov_x25519_keyexch_freectx(duplicate);
    return NULL;
  }
  return duplicate;
}

static int awslc_prov_x25519_keyexch_init(void *vctx, void *keydata,
                                          const OSSL_PARAM params[]) {
  AWSLC_PROV_X25519_KEYEXCH_CTX *ctx = (AWSLC_PROV_X25519_KEYEXCH_CTX *)vctx;

  (void)params;
  if (ctx == NULL) {
    return 0;
  }
  return awslc_prov_x25519_keyexch_hold(ctx, &ctx->pkey, keydata);
}

static int awslc_prov_x25519_keyexch_set_peer(void *vctx, void *keydata) {
  AWSLC_PROV_X25519_KEYEXCH_CTX *ctx = (AWSLC_PROV_X25519_KEYEXCH_CTX *)vctx;

  if (ctx == NULL) {
    return 0;
  }
  return awslc_prov_x25519_keyexch_hold(ctx, &ctx->peer, keydata);
}

// A NULL |secret| asks for the size.
static int awslc_prov_x25519_keyexch_derive(void *vctx, unsigned char *secret,
                                            size_t *secret_len,
                                            size_t out_size) {
  const AWSLC_PROV_X25519_KEYEXCH_CTX *ctx =
      (const AWSLC_PROV_X25519_KEYEXCH_CTX *)vctx;
  AWSLC_PROV_CALL call;

  if (ctx == NULL) {
    return 0;
  }
  if (ctx->pkey == NULL || ctx->peer == NULL || secret_len == NULL) {
    AWSLC_PROV_ERROR_RAISE(ctx->provctx, AWSLC_PROV_R_INVALID_PARAMETER,
                           AWSLC_PROV_X25519_NAME);
    return 0;
  }
  awslc_prov_call_begin(&call, ctx->provctx);
  *secret_len = out_size;
  const int ok =
      awslc_prov_be_x25519_derive(ctx->pkey, ctx->peer, secret, secret_len);
  if (secret == NULL) {
    return AWSLC_PROV_CALL_END(&call, ok, AWSLC_PROV_X25519_NAME);
  }
  int approved = 0;
  if (!AWSLC_PROV_CALL_END_UNAPPROVED(&call, ok, AWSLC_PROV_X25519_NAME,
                                      AWSLC_PROV_DERIVE_OPERATION_DESCRIPTION,
                                      &approved)) {
    if (ok) {
      awslc_prov_cleanse(secret, *secret_len);
    }
    return 0;
  }
  return 1;
}

// AWS-LC never approves an X25519 derive.
static int awslc_prov_x25519_keyexch_get_ctx_params(void *vctx,
                                                    OSSL_PARAM params[]) {
  const AWSLC_PROV_X25519_KEYEXCH_CTX *ctx =
      (const AWSLC_PROV_X25519_KEYEXCH_CTX *)vctx;

  if (ctx == NULL) {
    return 0;
  }
  return awslc_prov_param_set_int(
      ctx->provctx, params, OSSL_EXCHANGE_PARAM_FIPS_APPROVED_INDICATOR, 0);
}

static const OSSL_PARAM *awslc_prov_x25519_keyexch_gettable_ctx_params(
    void *vctx, void *provctx) {
  (void)vctx;
  (void)provctx;
  return awslc_prov_x25519_keyexch_gettable;
}

const OSSL_DISPATCH awslc_prov_x25519_keyexch_functions[] = {
    {OSSL_FUNC_KEYEXCH_NEWCTX,
     (void (*)(void))awslc_prov_x25519_keyexch_newctx},
    {OSSL_FUNC_KEYEXCH_FREECTX,
     (void (*)(void))awslc_prov_x25519_keyexch_freectx},
    {OSSL_FUNC_KEYEXCH_DUPCTX,
     (void (*)(void))awslc_prov_x25519_keyexch_dupctx},
    {OSSL_FUNC_KEYEXCH_INIT, (void (*)(void))awslc_prov_x25519_keyexch_init},
    {OSSL_FUNC_KEYEXCH_SET_PEER,
     (void (*)(void))awslc_prov_x25519_keyexch_set_peer},
    {OSSL_FUNC_KEYEXCH_DERIVE,
     (void (*)(void))awslc_prov_x25519_keyexch_derive},
    {OSSL_FUNC_KEYEXCH_GET_CTX_PARAMS,
     (void (*)(void))awslc_prov_x25519_keyexch_get_ctx_params},
    {OSSL_FUNC_KEYEXCH_GETTABLE_CTX_PARAMS,
     (void (*)(void))awslc_prov_x25519_keyexch_gettable_ctx_params},
    OSSL_DISPATCH_END};
