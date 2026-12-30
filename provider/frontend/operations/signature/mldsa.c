// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

// Front side: the ML-DSA signature's dispatch slots, over keydata from any of
// the ML-DSA key managers. libcrypto passes the whole message in one call, from
// EVP_DigestSign with no digest and from EVP_PKEY_sign_message_init alike.

#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/params.h>

#include <string.h>

#include "boundary.h"
#include "boundary/evp_pkey.h"
#include "boundary/operations/mldsa.h"
#include "frontend/operations/mldsa.h"
#include "frontend/provider.h"
#include "frontend/utils.h"

#define AWSLC_PROV_MLDSA_SIG_NAME "ML-DSA"

typedef struct {
  AWSLC_PROV_CTX *provctx;
  // An AWS-LC EVP_PKEY this context holds its own reference to.
  void *pkey;
  const char *name;
  int signing;
  // Whether the caller supplies mu rather than the message. Each init resets
  // it; the context string stays until it is set again.
  int is_mu;
  unsigned char context[AWSLC_PROV_MLDSA_MAX_CONTEXT_LEN];
  size_t context_len;
  // Set at init and cleared by any unapproved operation.
  int fips_approved;
} AWSLC_PROV_MLDSA_SIG_CTX;

static const OSSL_PARAM awslc_prov_mldsa_sig_settable[] = {
    OSSL_PARAM_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING, NULL, 0),
    OSSL_PARAM_int(OSSL_SIGNATURE_PARAM_MU, NULL), OSSL_PARAM_END};

static const OSSL_PARAM awslc_prov_mldsa_sig_gettable[] = {
    OSSL_PARAM_octet_string(OSSL_SIGNATURE_PARAM_ALGORITHM_ID, NULL, 0),
    OSSL_PARAM_int(OSSL_SIGNATURE_PARAM_FIPS_APPROVED_INDICATOR, NULL),
    OSSL_PARAM_END};

static OSSL_FUNC_signature_newctx_fn awslc_prov_mldsa_sig_newctx;
static OSSL_FUNC_signature_freectx_fn awslc_prov_mldsa_sig_freectx;
static OSSL_FUNC_signature_dupctx_fn awslc_prov_mldsa_sig_dupctx;
static OSSL_FUNC_signature_sign_message_init_fn
    awslc_prov_mldsa_sig_sign_message_init;
static OSSL_FUNC_signature_verify_message_init_fn
    awslc_prov_mldsa_sig_verify_message_init;
static OSSL_FUNC_signature_digest_sign_init_fn
    awslc_prov_mldsa_sig_digest_sign_init;
static OSSL_FUNC_signature_digest_verify_init_fn
    awslc_prov_mldsa_sig_digest_verify_init;
static OSSL_FUNC_signature_sign_fn awslc_prov_mldsa_sig_sign;
static OSSL_FUNC_signature_verify_fn awslc_prov_mldsa_sig_verify;
static OSSL_FUNC_signature_set_ctx_params_fn
    awslc_prov_mldsa_sig_set_ctx_params;
static OSSL_FUNC_signature_settable_ctx_params_fn
    awslc_prov_mldsa_sig_settable_ctx_params;
static OSSL_FUNC_signature_get_ctx_params_fn
    awslc_prov_mldsa_sig_get_ctx_params;
static OSSL_FUNC_signature_gettable_ctx_params_fn
    awslc_prov_mldsa_sig_gettable_ctx_params;

static void *awslc_prov_mldsa_sig_newctx(void *provctx, const char *propq) {
  AWSLC_PROV_MLDSA_SIG_CTX *ctx = NULL;
  AWSLC_PROV_CALL call;

  (void)propq;
  awslc_prov_call_begin(&call, provctx);
  ctx = awslc_prov_zalloc(sizeof(*ctx));
  if (!AWSLC_PROV_CALL_END(&call, ctx != NULL, AWSLC_PROV_MLDSA_SIG_NAME)) {
    return NULL;
  }
  ctx->provctx = (AWSLC_PROV_CTX *)provctx;
  ctx->name = AWSLC_PROV_MLDSA_SIG_NAME;
  return ctx;
}

static void awslc_prov_mldsa_sig_freectx(void *vctx) {
  AWSLC_PROV_MLDSA_SIG_CTX *ctx = (AWSLC_PROV_MLDSA_SIG_CTX *)vctx;

  if (ctx == NULL) {
    return;
  }
  awslc_prov_be_pkey_free(ctx->pkey);
  awslc_prov_clear_free(ctx, sizeof(*ctx));
}

static void *awslc_prov_mldsa_sig_dupctx(void *vctx) {
  const AWSLC_PROV_MLDSA_SIG_CTX *ctx = (const AWSLC_PROV_MLDSA_SIG_CTX *)vctx;
  AWSLC_PROV_MLDSA_SIG_CTX *copy = NULL;
  AWSLC_PROV_CALL call;

  if (ctx == NULL) {
    return NULL;
  }
  awslc_prov_call_begin(&call, ctx->provctx);
  copy = awslc_prov_zalloc(sizeof(*copy));
  if (copy != NULL) {
    *copy = *ctx;
    if (copy->pkey != NULL && !awslc_prov_be_pkey_up_ref(copy->pkey)) {
      awslc_prov_clear_free(copy, sizeof(*copy));
      copy = NULL;
    }
  }
  (void)AWSLC_PROV_CALL_END(&call, copy != NULL, ctx->name);
  return copy;
}

static int awslc_prov_mldsa_sig_refuse_param(
    const AWSLC_PROV_MLDSA_SIG_CTX *ctx, const char *key) {
  AWSLC_PROV_ERROR_RAISE(ctx->provctx, AWSLC_PROV_R_INVALID_PARAMETER, key);
  return 0;
}

static int awslc_prov_mldsa_sig_set_ctx_params(void *vctx,
                                               const OSSL_PARAM params[]) {
  AWSLC_PROV_MLDSA_SIG_CTX *ctx = (AWSLC_PROV_MLDSA_SIG_CTX *)vctx;
  const OSSL_PARAM *p = NULL;
  int value = 0;

  if (ctx == NULL) {
    return 0;
  }
  // Refused, not ignored: AWS-LC signs hedged and encodes every message, and a
  // signature made otherwise than the caller asked looks like any other. None
  // is settable, because only the value that matches AWS-LC is accepted.
  if (ctx->signing) {
    p = OSSL_PARAM_locate_const(params, OSSL_SIGNATURE_PARAM_TEST_ENTROPY);
    if (p != NULL) {
      return awslc_prov_mldsa_sig_refuse_param(ctx, p->key);
    }
    p = OSSL_PARAM_locate_const(params, OSSL_SIGNATURE_PARAM_DETERMINISTIC);
    if (p != NULL && (!OSSL_PARAM_get_int(p, &value) || value != 0)) {
      return awslc_prov_mldsa_sig_refuse_param(ctx, p->key);
    }
  }
  p = OSSL_PARAM_locate_const(params, OSSL_SIGNATURE_PARAM_MESSAGE_ENCODING);
  if (p != NULL && (!OSSL_PARAM_get_int(p, &value) || value == 0)) {
    return awslc_prov_mldsa_sig_refuse_param(ctx, p->key);
  }

  p = OSSL_PARAM_locate_const(params, OSSL_SIGNATURE_PARAM_CONTEXT_STRING);
  if (p != NULL) {
    const unsigned char *context = NULL;
    size_t context_len = 0;

    // A refused context string drops the one held before it, as OpenSSL's
    // default provider does, so a caller that ignores the failure signs under
    // no context rather than a stale one.
    ctx->context_len = 0;
    if (!awslc_prov_param_get_octets(ctx->provctx, params, p->key, &context,
                                     &context_len)) {
      return 0;
    }
    if (context_len > sizeof(ctx->context)) {
      return awslc_prov_mldsa_sig_refuse_param(ctx, p->key);
    }
    if (context_len != 0) {
      memcpy(ctx->context, context, context_len);
    }
    ctx->context_len = context_len;
  }
  p = OSSL_PARAM_locate_const(params, OSSL_SIGNATURE_PARAM_MU);
  if (p != NULL) {
    if (!OSSL_PARAM_get_int(p, &value)) {
      return awslc_prov_mldsa_sig_refuse_param(ctx, p->key);
    }
    ctx->is_mu = value != 0;
  }
  return 1;
}

// A NULL |keydata| keeps the key of an earlier init.
static int awslc_prov_mldsa_sig_init(void *vctx, void *keydata,
                                     const OSSL_PARAM params[], int signing) {
  AWSLC_PROV_MLDSA_SIG_CTX *ctx = (AWSLC_PROV_MLDSA_SIG_CTX *)vctx;
  const AWSLC_PROV_MLDSA_KEY *key = (const AWSLC_PROV_MLDSA_KEY *)keydata;
  AWSLC_PROV_CALL call;

  if (ctx == NULL) {
    return 0;
  }
  if (key == NULL ? ctx->pkey == NULL : key->pkey == NULL) {
    AWSLC_PROV_ERROR_RAISE(ctx->provctx, AWSLC_PROV_R_INVALID_PARAMETER,
                           ctx->name);
    return 0;
  }
  if (key != NULL) {
    awslc_prov_call_begin(&call, ctx->provctx);
    const int ok = awslc_prov_be_pkey_up_ref(key->pkey);
    if (!AWSLC_PROV_CALL_END(&call, ok, awslc_prov_mldsa_name(key->variant))) {
      return 0;
    }
    awslc_prov_be_pkey_free(ctx->pkey);
    ctx->pkey = key->pkey;
    ctx->name = awslc_prov_mldsa_name(key->variant);
  }
  ctx->signing = signing;
  ctx->is_mu = 0;
  ctx->fips_approved = awslc_prov_ctx_is_fips(ctx->provctx);
  return awslc_prov_mldsa_sig_set_ctx_params(ctx, params);
}

static int awslc_prov_mldsa_sig_sign_message_init(void *vctx, void *keydata,
                                                  const OSSL_PARAM params[]) {
  return awslc_prov_mldsa_sig_init(vctx, keydata, params, 1);
}

static int awslc_prov_mldsa_sig_verify_message_init(void *vctx, void *keydata,
                                                    const OSSL_PARAM params[]) {
  return awslc_prov_mldsa_sig_init(vctx, keydata, params, 0);
}

// ML-DSA hashes the message itself, so a named digest is refused.
static int awslc_prov_mldsa_sig_digest_init(void *vctx, const char *mdname,
                                            void *keydata,
                                            const OSSL_PARAM params[],
                                            int signing) {
  const AWSLC_PROV_MLDSA_SIG_CTX *ctx = (const AWSLC_PROV_MLDSA_SIG_CTX *)vctx;

  if (ctx != NULL && mdname != NULL && mdname[0] != '\0') {
    return awslc_prov_mldsa_sig_refuse_param(ctx, OSSL_SIGNATURE_PARAM_DIGEST);
  }
  return awslc_prov_mldsa_sig_init(vctx, keydata, params, signing);
}

static int awslc_prov_mldsa_sig_digest_sign_init(void *vctx, const char *mdname,
                                                 void *keydata,
                                                 const OSSL_PARAM params[]) {
  return awslc_prov_mldsa_sig_digest_init(vctx, mdname, keydata, params, 1);
}

static int awslc_prov_mldsa_sig_digest_verify_init(void *vctx,
                                                   const char *mdname,
                                                   void *keydata,
                                                   const OSSL_PARAM params[]) {
  return awslc_prov_mldsa_sig_digest_init(vctx, mdname, keydata, params, 0);
}

static int awslc_prov_mldsa_sig_ready(const AWSLC_PROV_MLDSA_SIG_CTX *ctx,
                                      int signing) {
  if (ctx == NULL) {
    return 0;
  }
  if (ctx->pkey == NULL || ctx->signing != signing) {
    AWSLC_PROV_ERROR_RAISE(ctx->provctx, AWSLC_PROV_R_INVALID_PARAMETER,
                           ctx->name);
    return 0;
  }
  return 1;
}

static AWSLC_PROV_MLDSA_MESSAGE awslc_prov_mldsa_sig_message(
    const AWSLC_PROV_MLDSA_SIG_CTX *ctx, const unsigned char *tbs,
    size_t tbslen) {
  const AWSLC_PROV_MLDSA_MESSAGE message = {
      .data = tbs,
      .len = tbslen,
      .is_mu = ctx->is_mu,
      .context = ctx->context,
      .context_len = ctx->context_len,
  };
  return message;
}

// A NULL |sig| asks for the size.
static int awslc_prov_mldsa_sig_sign(void *vctx, unsigned char *sig,
                                     size_t *siglen, size_t sigsize,
                                     const unsigned char *tbs, size_t tbslen) {
  AWSLC_PROV_MLDSA_SIG_CTX *ctx = (AWSLC_PROV_MLDSA_SIG_CTX *)vctx;
  AWSLC_PROV_CALL call;

  if (!awslc_prov_mldsa_sig_ready(ctx, 1)) {
    return 0;
  }
  const AWSLC_PROV_MLDSA_MESSAGE message =
      awslc_prov_mldsa_sig_message(ctx, tbs, tbslen);

  awslc_prov_call_begin(&call, ctx->provctx);
  const int ok =
      awslc_prov_be_mldsa_sign(ctx->pkey, &message, sig, siglen, sigsize);
  if (sig == NULL) {
    return AWSLC_PROV_CALL_END(&call, ok, ctx->name);
  }
  if (!AWSLC_PROV_CALL_END_CHECK_APPROVED(&call, ok, ctx->name,
                                          AWSLC_PROV_SIGN_OPERATION_DESCRIPTION,
                                          &ctx->fips_approved)) {
    awslc_prov_cleanse(sig, sigsize);
    return 0;
  }
  return 1;
}

static int awslc_prov_mldsa_sig_verify(void *vctx, const unsigned char *sig,
                                       size_t siglen, const unsigned char *tbs,
                                       size_t tbslen) {
  AWSLC_PROV_MLDSA_SIG_CTX *ctx = (AWSLC_PROV_MLDSA_SIG_CTX *)vctx;
  AWSLC_PROV_CALL call;

  if (!awslc_prov_mldsa_sig_ready(ctx, 0)) {
    return 0;
  }
  const AWSLC_PROV_MLDSA_MESSAGE message =
      awslc_prov_mldsa_sig_message(ctx, tbs, tbslen);

  awslc_prov_call_begin(&call, ctx->provctx);
  const int ok = awslc_prov_be_mldsa_verify(ctx->pkey, &message, sig, siglen);
  return AWSLC_PROV_CALL_END_CHECK_APPROVED(
      &call, ok, ctx->name, AWSLC_PROV_VERIFY_OPERATION_DESCRIPTION,
      &ctx->fips_approved);
}

static const OSSL_PARAM *awslc_prov_mldsa_sig_settable_ctx_params(
    void *vctx, void *provctx) {
  (void)vctx;
  (void)provctx;
  return awslc_prov_mldsa_sig_settable;
}

static int awslc_prov_mldsa_sig_get_ctx_params(void *vctx,
                                               OSSL_PARAM params[]) {
  const AWSLC_PROV_MLDSA_SIG_CTX *ctx = (const AWSLC_PROV_MLDSA_SIG_CTX *)vctx;

  if (ctx == NULL) {
    return 0;
  }
  const AWSLC_PROV_PARAM_OCTETS algorithm_id = {
      OSSL_SIGNATURE_PARAM_ALGORITHM_ID, awslc_prov_be_mldsa_get_algorithm_id,
      ctx->pkey};
  return awslc_prov_param_set_int(ctx->provctx, params,
                                  OSSL_SIGNATURE_PARAM_FIPS_APPROVED_INDICATOR,
                                  ctx->fips_approved) &&
         (ctx->pkey == NULL ||
          awslc_prov_param_set_octets(ctx->provctx, params, &algorithm_id));
}

static const OSSL_PARAM *awslc_prov_mldsa_sig_gettable_ctx_params(
    void *vctx, void *provctx) {
  (void)vctx;
  (void)provctx;
  return awslc_prov_mldsa_sig_gettable;
}

const OSSL_DISPATCH awslc_prov_mldsa_signature_functions[] = {
    {OSSL_FUNC_SIGNATURE_NEWCTX, (void (*)(void))awslc_prov_mldsa_sig_newctx},
    {OSSL_FUNC_SIGNATURE_FREECTX, (void (*)(void))awslc_prov_mldsa_sig_freectx},
    {OSSL_FUNC_SIGNATURE_DUPCTX, (void (*)(void))awslc_prov_mldsa_sig_dupctx},
    {OSSL_FUNC_SIGNATURE_SIGN_MESSAGE_INIT,
     (void (*)(void))awslc_prov_mldsa_sig_sign_message_init},
    {OSSL_FUNC_SIGNATURE_SIGN, (void (*)(void))awslc_prov_mldsa_sig_sign},
    {OSSL_FUNC_SIGNATURE_VERIFY_MESSAGE_INIT,
     (void (*)(void))awslc_prov_mldsa_sig_verify_message_init},
    {OSSL_FUNC_SIGNATURE_VERIFY, (void (*)(void))awslc_prov_mldsa_sig_verify},
    {OSSL_FUNC_SIGNATURE_DIGEST_SIGN_INIT,
     (void (*)(void))awslc_prov_mldsa_sig_digest_sign_init},
    {OSSL_FUNC_SIGNATURE_DIGEST_SIGN,
     (void (*)(void))awslc_prov_mldsa_sig_sign},
    {OSSL_FUNC_SIGNATURE_DIGEST_VERIFY_INIT,
     (void (*)(void))awslc_prov_mldsa_sig_digest_verify_init},
    {OSSL_FUNC_SIGNATURE_DIGEST_VERIFY,
     (void (*)(void))awslc_prov_mldsa_sig_verify},
    {OSSL_FUNC_SIGNATURE_SET_CTX_PARAMS,
     (void (*)(void))awslc_prov_mldsa_sig_set_ctx_params},
    {OSSL_FUNC_SIGNATURE_SETTABLE_CTX_PARAMS,
     (void (*)(void))awslc_prov_mldsa_sig_settable_ctx_params},
    {OSSL_FUNC_SIGNATURE_GET_CTX_PARAMS,
     (void (*)(void))awslc_prov_mldsa_sig_get_ctx_params},
    {OSSL_FUNC_SIGNATURE_GETTABLE_CTX_PARAMS,
     (void (*)(void))awslc_prov_mldsa_sig_gettable_ctx_params},
    OSSL_DISPATCH_END};
