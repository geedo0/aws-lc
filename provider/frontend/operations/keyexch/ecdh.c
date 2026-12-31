// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

// Front side: the ECDH key exchange's dispatch slots, over keydata from the EC
// key manager.

#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/params.h>

#include "boundary.h"
#include "boundary/operations/ec.h"
#include "boundary/utils.h"
#include "frontend/operations/ec.h"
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
  int fips_approved;
} AWSLC_PROV_ECDH_CTX;

static const OSSL_PARAM awslc_prov_ecdh_settable[] = {
    OSSL_PARAM_int(OSSL_EXCHANGE_PARAM_EC_ECDH_COFACTOR_MODE, NULL),
    OSSL_PARAM_utf8_string(OSSL_EXCHANGE_PARAM_KDF_TYPE, NULL, 0),
    OSSL_PARAM_END};

static const OSSL_PARAM awslc_prov_ecdh_gettable[] = {
    OSSL_PARAM_int(OSSL_EXCHANGE_PARAM_EC_ECDH_COFACTOR_MODE, NULL),
    OSSL_PARAM_utf8_string(OSSL_EXCHANGE_PARAM_KDF_TYPE, NULL, 0),
    OSSL_PARAM_utf8_string(OSSL_EXCHANGE_PARAM_KDF_DIGEST, NULL, 0),
    OSSL_PARAM_size_t(OSSL_EXCHANGE_PARAM_KDF_OUTLEN, NULL),
    OSSL_PARAM_int(OSSL_EXCHANGE_PARAM_FIPS_APPROVED_INDICATOR, NULL),
    OSSL_PARAM_END};

// The parameters of a KDF this exchange does not run. A caller that sets one
// asked for derived bytes, which a plain shared secret is not.
static const char *const awslc_prov_ecdh_kdf_params[] = {
    OSSL_EXCHANGE_PARAM_KDF_DIGEST, OSSL_EXCHANGE_PARAM_KDF_DIGEST_PROPS,
    OSSL_EXCHANGE_PARAM_KDF_OUTLEN, OSSL_EXCHANGE_PARAM_KDF_UKM};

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
    copy->ecdh = awslc_prov_be_ecdh_dup(ctx->ecdh);
    ok = ctx->ecdh == NULL || copy->ecdh != NULL;
  }
  if (!AWSLC_PROV_CALL_END(&call, ok, AWSLC_PROV_ECDH_NAME)) {
    awslc_prov_ecdh_freectx(copy);
    return NULL;
  }
  return copy;
}

// Sets |*cofactor_mode| to -1, the key's own mode, when |params| has none.
static int awslc_prov_ecdh_parse_params(const AWSLC_PROV_CTX *provctx,
                                        const OSSL_PARAM params[],
                                        int *cofactor_mode) {
  const OSSL_PARAM *p = NULL;
  char name[64];

  *cofactor_mode = -1;
  if (params == NULL) {
    return 1;
  }
  for (size_t i = 0; i < AWSLC_PROV_COUNT(awslc_prov_ecdh_kdf_params); i++) {
    const char *key = awslc_prov_ecdh_kdf_params[i];

    if (OSSL_PARAM_locate_const(params, key) != NULL) {
      AWSLC_PROV_ERROR_RAISE(provctx, AWSLC_PROV_R_INVALID_PARAMETER, key);
      return 0;
    }
  }
  // AWS-LC implements no key derivation function OpenSSL's ECDH names, so the
  // only type this takes is the empty one, meaning the raw shared secret.
  p = OSSL_PARAM_locate_const(params, OSSL_EXCHANGE_PARAM_KDF_TYPE);
  if (p != NULL && (!awslc_prov_param_get_utf8_string(p, name, sizeof(name)) ||
                    name[0] != '\0')) {
    AWSLC_PROV_ERROR_RAISE(provctx, AWSLC_PROV_R_INVALID_PARAMETER,
                           OSSL_EXCHANGE_PARAM_KDF_TYPE);
    return 0;
  }
  p = OSSL_PARAM_locate_const(params,
                              OSSL_EXCHANGE_PARAM_EC_ECDH_COFACTOR_MODE);
  if (p != NULL && (!OSSL_PARAM_get_int(p, cofactor_mode) ||
                    *cofactor_mode < -1 || *cofactor_mode > 1)) {
    AWSLC_PROV_ERROR_RAISE(provctx, AWSLC_PROV_R_INVALID_PARAMETER,
                           OSSL_EXCHANGE_PARAM_EC_ECDH_COFACTOR_MODE);
    return 0;
  }
  return 1;
}

static int awslc_prov_ecdh_set_ctx_params(void *vctx,
                                          const OSSL_PARAM params[]) {
  AWSLC_PROV_ECDH_CTX *ctx = (AWSLC_PROV_ECDH_CTX *)vctx;
  int cofactor_mode = -1;

  if (ctx == NULL) {
    return 0;
  }
  if (params == NULL || params[0].key == NULL) {
    return 1;
  }
  if (!awslc_prov_ecdh_parse_params(ctx->provctx, params, &cofactor_mode)) {
    return 0;
  }
  if (OSSL_PARAM_locate_const(
          params, OSSL_EXCHANGE_PARAM_EC_ECDH_COFACTOR_MODE) != NULL) {
    ctx->cofactor_mode = cofactor_mode;
  }
  return 1;
}

static const OSSL_PARAM *awslc_prov_ecdh_settable_ctx_params(void *vctx,
                                                             void *provctx) {
  (void)vctx;
  (void)provctx;
  return awslc_prov_ecdh_settable;
}

// The KDF parameters read as the no-KDF state they are permanently in, which
// is what default reports before a KDF is set. CMS reads them before it tries
// to set one, and a refusal there would hide the one that names the KDF.
static int awslc_prov_ecdh_get_ctx_params(void *vctx, OSSL_PARAM params[]) {
  const AWSLC_PROV_ECDH_CTX *ctx = (const AWSLC_PROV_ECDH_CTX *)vctx;

  if (ctx == NULL) {
    return 0;
  }
  return awslc_prov_param_set_int(
             ctx->provctx, params, OSSL_EXCHANGE_PARAM_EC_ECDH_COFACTOR_MODE,
             ctx->cofactor_mode == -1 ? 0 : ctx->cofactor_mode) &&
         awslc_prov_param_set_utf8_string(ctx->provctx, params,
                                          OSSL_EXCHANGE_PARAM_KDF_DIGEST, "") &&
         awslc_prov_param_set_size_t(ctx->provctx, params,
                                     OSSL_EXCHANGE_PARAM_KDF_OUTLEN, 0) &&
         awslc_prov_param_set_utf8_string(ctx->provctx, params,
                                          OSSL_EXCHANGE_PARAM_KDF_TYPE, "") &&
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
  int cofactor_mode = -1;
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
  if (!awslc_prov_ecdh_parse_params(ctx->provctx, params, &cofactor_mode)) {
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
  // Init resets what a previous operation left, as default's does.
  ctx->cofactor_mode = cofactor_mode;
  ctx->fips_approved = awslc_prov_ctx_is_fips(ctx->provctx);
  return 1;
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
  awslc_prov_call_begin(&call, ctx->provctx);
  *secretlen = outlen;
  ok = awslc_prov_be_ecdh_derive(ctx->ecdh, secret, secretlen);
  if (secret == NULL) {
    return AWSLC_PROV_CALL_END(&call, ok, AWSLC_PROV_ECDH_NAME);
  }
  ok = AWSLC_PROV_CALL_END_CHECK_APPROVED(
      &call, ok, AWSLC_PROV_ECDH_NAME, AWSLC_PROV_DERIVE_OPERATION_DESCRIPTION,
      &approved);
  ctx->fips_approved = ctx->fips_approved && approved;
  if (!ok) {
    awslc_prov_cleanse(secret, outlen);
  }
  return ok;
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
