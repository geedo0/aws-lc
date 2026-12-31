// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

// Front side: the ED25519 and ED25519ph signatures' dispatch slots. Both sign
// with an Ed25519 key and share one context; a row's init functions choose the
// RFC 8032 instance and whether the caller hashes the message:
//
//   Row        Init                    Instance             Input
//   ED25519    digest_{sign,verify}    Ed25519, settable    message
//   ED25519    {sign,verify}_message   Ed25519              message
//   ED25519    {sign,verify}           Ed25519, settable    SHA-512 digest
//   ED25519ph  {sign,verify}_message   Ed25519ph            message
//   ED25519ph  {sign,verify}           Ed25519ph            SHA-512 digest
//
// Only Ed25519ph takes a digest, so the third init needs the caller to select
// it before signing.

#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/params.h>

#include <strings.h>

#include "boundary.h"
#include "boundary/evp_pkey.h"
#include "boundary/operations/ecx.h"
#include "frontend/evp_pkey.h"
#include "frontend/operations/ecx.h"
#include "frontend/provider.h"
#include "frontend/utils.h"

// The longest context string RFC 8032 allows.
#define AWSLC_PROV_ED25519_CONTEXT_SIZE 255
#define AWSLC_PROV_ED25519_ALGORITHM_ID_SIZE 16

typedef struct {
  AWSLC_PROV_CTX *provctx;
  // An AWS-LC EVP_PKEY this context holds its own reference to.
  void *pkey;
  // Whether the instance is Ed25519ph rather than Ed25519.
  int ph;
  int instance_fixed;
  // Whether the caller supplies the message's SHA-512 digest.
  int prehashed;
  unsigned char context[AWSLC_PROV_ED25519_CONTEXT_SIZE];
  size_t context_len;
  // Set at init and cleared by any unapproved operation.
  int fips_approved;
} AWSLC_PROV_ED25519_SIG_CTX;

static const OSSL_PARAM awslc_prov_ed25519_sig_settable[] = {
    OSSL_PARAM_utf8_string(OSSL_SIGNATURE_PARAM_INSTANCE, NULL, 0),
    OSSL_PARAM_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING, NULL, 0),
    OSSL_PARAM_END};

static const OSSL_PARAM awslc_prov_ed25519_sig_settable_fixed_instance[] = {
    OSSL_PARAM_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING, NULL, 0),
    OSSL_PARAM_END};

static const OSSL_PARAM awslc_prov_ed25519_sig_gettable[] = {
    OSSL_PARAM_octet_string(OSSL_SIGNATURE_PARAM_ALGORITHM_ID, NULL, 0),
    OSSL_PARAM_int(OSSL_SIGNATURE_PARAM_FIPS_APPROVED_INDICATOR, NULL),
    OSSL_PARAM_END};

static OSSL_FUNC_signature_newctx_fn awslc_prov_ed25519_sig_newctx;
static OSSL_FUNC_signature_freectx_fn awslc_prov_ed25519_sig_freectx;
static OSSL_FUNC_signature_dupctx_fn awslc_prov_ed25519_sig_dupctx;
static OSSL_FUNC_signature_query_key_types_fn
    awslc_prov_ed25519_sig_query_key_types;
static OSSL_FUNC_signature_sign_init_fn awslc_prov_ed25519_sig_prehash_init;
static OSSL_FUNC_signature_sign_message_init_fn
    awslc_prov_ed25519_sig_message_init;
static OSSL_FUNC_signature_sign_init_fn awslc_prov_ed25519ph_sig_prehash_init;
static OSSL_FUNC_signature_sign_message_init_fn
    awslc_prov_ed25519ph_sig_message_init;
static OSSL_FUNC_signature_digest_sign_init_fn
    awslc_prov_ed25519_sig_digest_init;
static OSSL_FUNC_signature_sign_fn awslc_prov_ed25519_sig_sign;
static OSSL_FUNC_signature_verify_fn awslc_prov_ed25519_sig_verify;
static OSSL_FUNC_signature_get_ctx_params_fn
    awslc_prov_ed25519_sig_get_ctx_params;
static OSSL_FUNC_signature_gettable_ctx_params_fn
    awslc_prov_ed25519_sig_gettable_ctx_params;
static OSSL_FUNC_signature_set_ctx_params_fn
    awslc_prov_ed25519_sig_set_ctx_params;
static OSSL_FUNC_signature_settable_ctx_params_fn
    awslc_prov_ed25519_sig_settable_ctx_params;
static OSSL_FUNC_signature_settable_ctx_params_fn
    awslc_prov_ed25519ph_sig_settable_ctx_params;

static const char *awslc_prov_ed25519_sig_name(
    const AWSLC_PROV_ED25519_SIG_CTX *ctx) {
  return ctx->ph ? AWSLC_PROV_ED25519PH_NAME : AWSLC_PROV_ED25519_NAME;
}

static void *awslc_prov_ed25519_sig_newctx(void *provctx, const char *propq) {
  AWSLC_PROV_ED25519_SIG_CTX *ctx = NULL;
  AWSLC_PROV_CALL call;

  // SHA-512 is AWS-LC's own, so there is nothing to fetch with |propq|.
  (void)propq;
  awslc_prov_call_begin(&call, provctx);
  ctx = awslc_prov_zalloc(sizeof(*ctx));
  if (!AWSLC_PROV_CALL_END(&call, ctx != NULL, AWSLC_PROV_ED25519_NAME)) {
    return NULL;
  }
  ctx->provctx = (AWSLC_PROV_CTX *)provctx;
  return ctx;
}

static void awslc_prov_ed25519_sig_freectx(void *vctx) {
  AWSLC_PROV_ED25519_SIG_CTX *ctx = (AWSLC_PROV_ED25519_SIG_CTX *)vctx;

  if (ctx == NULL) {
    return;
  }
  awslc_prov_be_pkey_free(ctx->pkey);
  awslc_prov_clear_free(ctx, sizeof(*ctx));
}

static void *awslc_prov_ed25519_sig_dupctx(void *vctx) {
  const AWSLC_PROV_ED25519_SIG_CTX *ctx =
      (const AWSLC_PROV_ED25519_SIG_CTX *)vctx;
  AWSLC_PROV_ED25519_SIG_CTX *duplicate = NULL;
  AWSLC_PROV_CALL call;

  if (ctx == NULL) {
    return NULL;
  }
  awslc_prov_call_begin(&call, ctx->provctx);
  duplicate = awslc_prov_zalloc(sizeof(*duplicate));
  if (duplicate != NULL) {
    *duplicate = *ctx;
    if (ctx->pkey != NULL && !awslc_prov_be_pkey_up_ref(ctx->pkey)) {
      awslc_prov_clear_free(duplicate, sizeof(*duplicate));
      duplicate = NULL;
    }
  }
  if (!AWSLC_PROV_CALL_END(&call, duplicate != NULL,
                           awslc_prov_ed25519_sig_name(ctx))) {
    return NULL;
  }
  return duplicate;
}

static const char **awslc_prov_ed25519_sig_query_key_types(void) {
  static const char *types[] = {AWSLC_PROV_ED25519_NAME, NULL};

  return types;
}

static int awslc_prov_ed25519_sig_set_ctx_params(void *vctx,
                                                 const OSSL_PARAM params[]) {
  AWSLC_PROV_ED25519_SIG_CTX *ctx = (AWSLC_PROV_ED25519_SIG_CTX *)vctx;
  const OSSL_PARAM *p = NULL;

  if (ctx == NULL) {
    return 0;
  }
  p = OSSL_PARAM_locate_const(params, OSSL_SIGNATURE_PARAM_INSTANCE);
  if (p != NULL) {
    char instance[64];
    int ph = 0;
    int ok = !ctx->instance_fixed &&
             awslc_prov_param_get_utf8_string(p, instance, sizeof(instance));

    if (ok) {
      ph = strcasecmp(instance, AWSLC_PROV_ED25519PH_NAME) == 0;
      ok = ph || strcasecmp(instance, AWSLC_PROV_ED25519_NAME) == 0;
    }
    if (!ok) {
      AWSLC_PROV_ERROR_RAISE(ctx->provctx, AWSLC_PROV_R_INVALID_PARAMETER,
                             OSSL_SIGNATURE_PARAM_INSTANCE);
      return 0;
    }
    ctx->ph = ph;
  }
  p = OSSL_PARAM_locate_const(params, OSSL_SIGNATURE_PARAM_CONTEXT_STRING);
  if (p != NULL) {
    void *context = ctx->context;

    // Fails for NULL data, whatever length comes with it.
    if (!OSSL_PARAM_get_octet_string(p, &context, sizeof(ctx->context),
                                     &ctx->context_len)) {
      ctx->context_len = 0;
      AWSLC_PROV_ERROR_RAISE(ctx->provctx, AWSLC_PROV_R_INVALID_PARAMETER,
                             OSSL_SIGNATURE_PARAM_CONTEXT_STRING);
      return 0;
    }
  }
  return 1;
}

static const OSSL_PARAM *awslc_prov_ed25519_sig_settable_ctx_params(
    void *vctx, void *provctx) {
  const AWSLC_PROV_ED25519_SIG_CTX *ctx =
      (const AWSLC_PROV_ED25519_SIG_CTX *)vctx;

  (void)provctx;
  return ctx != NULL && ctx->instance_fixed
             ? awslc_prov_ed25519_sig_settable_fixed_instance
             : awslc_prov_ed25519_sig_settable;
}

static const OSSL_PARAM *awslc_prov_ed25519ph_sig_settable_ctx_params(
    void *vctx, void *provctx) {
  (void)vctx;
  (void)provctx;
  return awslc_prov_ed25519_sig_settable_fixed_instance;
}

static int awslc_prov_ed25519_sig_init(void *vctx, void *keydata,
                                       const OSSL_PARAM params[], int ph,
                                       int instance_fixed, int prehashed) {
  AWSLC_PROV_ED25519_SIG_CTX *ctx = (AWSLC_PROV_ED25519_SIG_CTX *)vctx;
  const AWSLC_PROV_PKEY *key = (const AWSLC_PROV_PKEY *)keydata;
  AWSLC_PROV_CALL call;

  if (ctx == NULL) {
    return 0;
  }
  if (key == NULL || key->pkey == NULL) {
    AWSLC_PROV_ERROR_RAISE(ctx->provctx, AWSLC_PROV_R_INVALID_PARAMETER,
                           AWSLC_PROV_ED25519_NAME);
    return 0;
  }
  awslc_prov_call_begin(&call, ctx->provctx);
  const int ok = awslc_prov_be_pkey_up_ref(key->pkey);
  if (!AWSLC_PROV_CALL_END(&call, ok, AWSLC_PROV_ED25519_NAME)) {
    return 0;
  }
  awslc_prov_be_pkey_free(ctx->pkey);
  ctx->pkey = key->pkey;
  ctx->ph = ph;
  ctx->instance_fixed = instance_fixed;
  ctx->prehashed = prehashed;
  ctx->context_len = 0;
  ctx->fips_approved = awslc_prov_ctx_is_fips(ctx->provctx);
  return awslc_prov_ed25519_sig_set_ctx_params(ctx, params);
}

static int awslc_prov_ed25519_sig_prehash_init(void *vctx, void *keydata,
                                               const OSSL_PARAM params[]) {
  return awslc_prov_ed25519_sig_init(vctx, keydata, params, /*ph=*/0,
                                     /*instance_fixed=*/0, /*prehashed=*/1);
}

static int awslc_prov_ed25519_sig_message_init(void *vctx, void *keydata,
                                               const OSSL_PARAM params[]) {
  return awslc_prov_ed25519_sig_init(vctx, keydata, params, /*ph=*/0,
                                     /*instance_fixed=*/1, /*prehashed=*/0);
}

static int awslc_prov_ed25519ph_sig_prehash_init(void *vctx, void *keydata,
                                                 const OSSL_PARAM params[]) {
  return awslc_prov_ed25519_sig_init(vctx, keydata, params, /*ph=*/1,
                                     /*instance_fixed=*/1, /*prehashed=*/1);
}

static int awslc_prov_ed25519ph_sig_message_init(void *vctx, void *keydata,
                                                 const OSSL_PARAM params[]) {
  return awslc_prov_ed25519_sig_init(vctx, keydata, params, /*ph=*/1,
                                     /*instance_fixed=*/1, /*prehashed=*/0);
}

// A NULL |keydata| keeps the key, instance, and context string of the previous
// init.
static int awslc_prov_ed25519_sig_digest_init(void *vctx, const char *digest,
                                              void *keydata,
                                              const OSSL_PARAM params[]) {
  AWSLC_PROV_ED25519_SIG_CTX *ctx = (AWSLC_PROV_ED25519_SIG_CTX *)vctx;

  if (ctx == NULL) {
    return 0;
  }
  if (digest != NULL && digest[0] != '\0') {
    AWSLC_PROV_ERROR_RAISE(ctx->provctx, AWSLC_PROV_R_INVALID_PARAMETER,
                           OSSL_SIGNATURE_PARAM_DIGEST);
    return 0;
  }
  if (keydata == NULL && ctx->pkey != NULL) {
    return awslc_prov_ed25519_sig_set_ctx_params(ctx, params);
  }
  return awslc_prov_ed25519_sig_init(ctx, keydata, params, /*ph=*/0,
                                     /*instance_fixed=*/0, /*prehashed=*/0);
}

// Whether the instance can take the operation's input and context string. The
// parameters may arrive in any order, so only the operation can tell.
static int awslc_prov_ed25519_sig_ready(const AWSLC_PROV_ED25519_SIG_CTX *ctx) {
  const char *invalid = NULL;

  if (ctx->pkey == NULL) {
    invalid = AWSLC_PROV_ED25519_NAME;
  } else if (!ctx->ph && ctx->prehashed) {
    invalid = OSSL_SIGNATURE_PARAM_INSTANCE;
  } else if (!ctx->ph && ctx->context_len > 0) {
    invalid = OSSL_SIGNATURE_PARAM_CONTEXT_STRING;
  }
  if (invalid != NULL) {
    AWSLC_PROV_ERROR_RAISE(ctx->provctx, AWSLC_PROV_R_INVALID_PARAMETER,
                           invalid);
    return 0;
  }
  return 1;
}

// A NULL |sig| asks for the size.
static int awslc_prov_ed25519_sig_sign(void *vctx, unsigned char *sig,
                                       size_t *siglen, size_t sigsize,
                                       const unsigned char *tbs,
                                       size_t tbslen) {
  AWSLC_PROV_ED25519_SIG_CTX *ctx = (AWSLC_PROV_ED25519_SIG_CTX *)vctx;
  AWSLC_PROV_CALL call;

  if (ctx == NULL) {
    return 0;
  }
  if (sig == NULL) {
    *siglen = AWSLC_PROV_ED25519_SIG_LEN;
    return 1;
  }
  if (!awslc_prov_ed25519_sig_ready(ctx)) {
    return 0;
  }
  if (sigsize < AWSLC_PROV_ED25519_SIG_LEN) {
    AWSLC_PROV_ERROR_RAISE(ctx->provctx, AWSLC_PROV_R_OUTPUT_BUFFER_TOO_SMALL,
                           awslc_prov_ed25519_sig_name(ctx));
    return 0;
  }

  awslc_prov_call_begin(&call, ctx->provctx);
  const int ok =
      ctx->ph ? awslc_prov_be_ed25519ph_sign(ctx->pkey, ctx->prehashed,
                                             ctx->context, ctx->context_len,
                                             tbs, tbslen, sig)
              : awslc_prov_be_ed25519_sign(ctx->pkey, tbs, tbslen, sig);
  if (!AWSLC_PROV_CALL_END_CHECK_APPROVED(
          &call, ok, awslc_prov_ed25519_sig_name(ctx),
          AWSLC_PROV_SIGN_OPERATION_DESCRIPTION, &ctx->fips_approved)) {
    if (ok) {
      awslc_prov_cleanse(sig, AWSLC_PROV_ED25519_SIG_LEN);
    }
    return 0;
  }
  *siglen = AWSLC_PROV_ED25519_SIG_LEN;
  return 1;
}

static int awslc_prov_ed25519_sig_verify(void *vctx, const unsigned char *sig,
                                         size_t siglen,
                                         const unsigned char *tbs,
                                         size_t tbslen) {
  AWSLC_PROV_ED25519_SIG_CTX *ctx = (AWSLC_PROV_ED25519_SIG_CTX *)vctx;
  AWSLC_PROV_CALL call;

  if (ctx == NULL || !awslc_prov_ed25519_sig_ready(ctx)) {
    return 0;
  }
  awslc_prov_call_begin(&call, ctx->provctx);
  const int ok =
      ctx->ph
          ? awslc_prov_be_ed25519ph_verify(ctx->pkey, ctx->prehashed,
                                           ctx->context, ctx->context_len, tbs,
                                           tbslen, sig, siglen)
          : awslc_prov_be_ed25519_verify(ctx->pkey, tbs, tbslen, sig, siglen);
  return AWSLC_PROV_CALL_END_CHECK_APPROVED(
      &call, ok, awslc_prov_ed25519_sig_name(ctx),
      AWSLC_PROV_VERIFY_OPERATION_DESCRIPTION, &ctx->fips_approved);
}

static int awslc_prov_ed25519_sig_get_ctx_params(void *vctx,
                                                 OSSL_PARAM params[]) {
  const AWSLC_PROV_ED25519_SIG_CTX *ctx =
      (const AWSLC_PROV_ED25519_SIG_CTX *)vctx;
  AWSLC_PROV_CALL call;

  if (ctx == NULL ||
      !awslc_prov_param_set_int(ctx->provctx, params,
                                OSSL_SIGNATURE_PARAM_FIPS_APPROVED_INDICATOR,
                                ctx->fips_approved)) {
    return 0;
  }
  // X.509 signs under this AlgorithmIdentifier. RFC 8410 defines none for
  // Ed25519ph, so the request is refused rather than answered with plain
  // Ed25519's, which would yield a signature no verifier can check. Refused
  // and not left unanswered because ASN1_item_sign_ctx reads return_size
  // without checking that the param was answered.
  if (OSSL_PARAM_locate(params, OSSL_SIGNATURE_PARAM_ALGORITHM_ID) != NULL) {
    unsigned char aid[AWSLC_PROV_ED25519_ALGORITHM_ID_SIZE];
    size_t aid_len = 0;

    if (ctx->ph) {
      AWSLC_PROV_ERROR_RAISE(ctx->provctx, AWSLC_PROV_R_INVALID_PARAMETER,
                             OSSL_SIGNATURE_PARAM_ALGORITHM_ID);
      return 0;
    }

    awslc_prov_call_begin(&call, ctx->provctx);
    const int ok =
        awslc_prov_be_ed25519_algorithm_id(aid, sizeof(aid), &aid_len);
    if (!AWSLC_PROV_CALL_END(&call, ok, OSSL_SIGNATURE_PARAM_ALGORITHM_ID) ||
        !awslc_prov_param_set_octet_string(ctx->provctx, params,
                                           OSSL_SIGNATURE_PARAM_ALGORITHM_ID,
                                           aid, aid_len)) {
      return 0;
    }
  }
  return 1;
}

static const OSSL_PARAM *awslc_prov_ed25519_sig_gettable_ctx_params(
    void *vctx, void *provctx) {
  (void)vctx;
  (void)provctx;
  return awslc_prov_ed25519_sig_gettable;
}

const OSSL_DISPATCH awslc_prov_ed25519_signature_functions[] = {
    {OSSL_FUNC_SIGNATURE_NEWCTX, (void (*)(void))awslc_prov_ed25519_sig_newctx},
    {OSSL_FUNC_SIGNATURE_FREECTX,
     (void (*)(void))awslc_prov_ed25519_sig_freectx},
    {OSSL_FUNC_SIGNATURE_DUPCTX, (void (*)(void))awslc_prov_ed25519_sig_dupctx},
    {OSSL_FUNC_SIGNATURE_QUERY_KEY_TYPES,
     (void (*)(void))awslc_prov_ed25519_sig_query_key_types},
    {OSSL_FUNC_SIGNATURE_SIGN_INIT,
     (void (*)(void))awslc_prov_ed25519_sig_prehash_init},
    {OSSL_FUNC_SIGNATURE_SIGN_MESSAGE_INIT,
     (void (*)(void))awslc_prov_ed25519_sig_message_init},
    {OSSL_FUNC_SIGNATURE_SIGN, (void (*)(void))awslc_prov_ed25519_sig_sign},
    {OSSL_FUNC_SIGNATURE_VERIFY_INIT,
     (void (*)(void))awslc_prov_ed25519_sig_prehash_init},
    {OSSL_FUNC_SIGNATURE_VERIFY_MESSAGE_INIT,
     (void (*)(void))awslc_prov_ed25519_sig_message_init},
    {OSSL_FUNC_SIGNATURE_VERIFY, (void (*)(void))awslc_prov_ed25519_sig_verify},
    {OSSL_FUNC_SIGNATURE_DIGEST_SIGN_INIT,
     (void (*)(void))awslc_prov_ed25519_sig_digest_init},
    {OSSL_FUNC_SIGNATURE_DIGEST_SIGN,
     (void (*)(void))awslc_prov_ed25519_sig_sign},
    {OSSL_FUNC_SIGNATURE_DIGEST_VERIFY_INIT,
     (void (*)(void))awslc_prov_ed25519_sig_digest_init},
    {OSSL_FUNC_SIGNATURE_DIGEST_VERIFY,
     (void (*)(void))awslc_prov_ed25519_sig_verify},
    {OSSL_FUNC_SIGNATURE_GET_CTX_PARAMS,
     (void (*)(void))awslc_prov_ed25519_sig_get_ctx_params},
    {OSSL_FUNC_SIGNATURE_GETTABLE_CTX_PARAMS,
     (void (*)(void))awslc_prov_ed25519_sig_gettable_ctx_params},
    {OSSL_FUNC_SIGNATURE_SET_CTX_PARAMS,
     (void (*)(void))awslc_prov_ed25519_sig_set_ctx_params},
    {OSSL_FUNC_SIGNATURE_SETTABLE_CTX_PARAMS,
     (void (*)(void))awslc_prov_ed25519_sig_settable_ctx_params},
    OSSL_DISPATCH_END};

const OSSL_DISPATCH awslc_prov_ed25519ph_signature_functions[] = {
    {OSSL_FUNC_SIGNATURE_NEWCTX, (void (*)(void))awslc_prov_ed25519_sig_newctx},
    {OSSL_FUNC_SIGNATURE_FREECTX,
     (void (*)(void))awslc_prov_ed25519_sig_freectx},
    {OSSL_FUNC_SIGNATURE_DUPCTX, (void (*)(void))awslc_prov_ed25519_sig_dupctx},
    {OSSL_FUNC_SIGNATURE_QUERY_KEY_TYPES,
     (void (*)(void))awslc_prov_ed25519_sig_query_key_types},
    {OSSL_FUNC_SIGNATURE_SIGN_INIT,
     (void (*)(void))awslc_prov_ed25519ph_sig_prehash_init},
    {OSSL_FUNC_SIGNATURE_SIGN_MESSAGE_INIT,
     (void (*)(void))awslc_prov_ed25519ph_sig_message_init},
    {OSSL_FUNC_SIGNATURE_SIGN, (void (*)(void))awslc_prov_ed25519_sig_sign},
    {OSSL_FUNC_SIGNATURE_VERIFY_INIT,
     (void (*)(void))awslc_prov_ed25519ph_sig_prehash_init},
    {OSSL_FUNC_SIGNATURE_VERIFY_MESSAGE_INIT,
     (void (*)(void))awslc_prov_ed25519ph_sig_message_init},
    {OSSL_FUNC_SIGNATURE_VERIFY, (void (*)(void))awslc_prov_ed25519_sig_verify},
    {OSSL_FUNC_SIGNATURE_GET_CTX_PARAMS,
     (void (*)(void))awslc_prov_ed25519_sig_get_ctx_params},
    {OSSL_FUNC_SIGNATURE_GETTABLE_CTX_PARAMS,
     (void (*)(void))awslc_prov_ed25519_sig_gettable_ctx_params},
    {OSSL_FUNC_SIGNATURE_SET_CTX_PARAMS,
     (void (*)(void))awslc_prov_ed25519_sig_set_ctx_params},
    {OSSL_FUNC_SIGNATURE_SETTABLE_CTX_PARAMS,
     (void (*)(void))awslc_prov_ed25519ph_sig_settable_ctx_params},
    OSSL_DISPATCH_END};
