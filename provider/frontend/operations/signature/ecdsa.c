// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

// Front side: the ECDSA signature's dispatch slots, over keydata from the EC
// key manager.

#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/params.h>

#include <string.h>

#include "boundary.h"
#include "boundary/operations/ec.h"
#include "boundary/operations/signature.h"
#include "boundary/utils.h"
#include "frontend/operations/ec.h"
#include "frontend/operations/signature/signature.h"
#include "frontend/provider.h"
#include "frontend/utils.h"

#define AWSLC_PROV_ECDSA_NAME "ECDSA"

typedef struct {
  AWSLC_PROV_CTX *provctx;
  // An AWS-LC EC_KEY
  void *ec;
  // Copied from the key at init.
  AWSLC_PROV_EC_CURVE curve;
  // An AWS-LC signature.
  void *sig;
  AWSLC_PROV_SIGNATURE_VERDICT *verdict;
} AWSLC_PROV_ECDSA_CTX;

static const OSSL_PARAM awslc_prov_ecdsa_settable[] = {
    OSSL_PARAM_utf8_string(OSSL_SIGNATURE_PARAM_DIGEST, NULL, 0),
    OSSL_PARAM_size_t(OSSL_SIGNATURE_PARAM_DIGEST_SIZE, NULL),
    OSSL_PARAM_uint(OSSL_SIGNATURE_PARAM_NONCE_TYPE, NULL), OSSL_PARAM_END};

// With the digest fixed, neither it nor its size is settable.
static const OSSL_PARAM awslc_prov_ecdsa_settable_fixed_digest[] = {
    OSSL_PARAM_uint(OSSL_SIGNATURE_PARAM_NONCE_TYPE, NULL), OSSL_PARAM_END};

static const OSSL_PARAM awslc_prov_ecdsa_gettable[] = {
    OSSL_PARAM_octet_string(OSSL_SIGNATURE_PARAM_ALGORITHM_ID, NULL, 0),
    OSSL_PARAM_utf8_string(OSSL_SIGNATURE_PARAM_DIGEST, NULL, 0),
    OSSL_PARAM_size_t(OSSL_SIGNATURE_PARAM_DIGEST_SIZE, NULL),
    OSSL_PARAM_uint(OSSL_SIGNATURE_PARAM_NONCE_TYPE, NULL),
    OSSL_PARAM_int(OSSL_SIGNATURE_PARAM_FIPS_APPROVED_INDICATOR, NULL),
    OSSL_PARAM_END};

static OSSL_FUNC_signature_newctx_fn awslc_prov_ecdsa_newctx;
static OSSL_FUNC_signature_freectx_fn awslc_prov_ecdsa_freectx;
static OSSL_FUNC_signature_dupctx_fn awslc_prov_ecdsa_dupctx;
static OSSL_FUNC_signature_sign_init_fn awslc_prov_ecdsa_sign_init;
static OSSL_FUNC_signature_sign_fn awslc_prov_ecdsa_sign_op;
static OSSL_FUNC_signature_verify_init_fn awslc_prov_ecdsa_verify_init;
static OSSL_FUNC_signature_verify_fn awslc_prov_ecdsa_verify_op;
static OSSL_FUNC_signature_digest_sign_init_fn
    awslc_prov_ecdsa_digest_sign_init;
static OSSL_FUNC_signature_digest_sign_update_fn awslc_prov_ecdsa_digest_update;
static OSSL_FUNC_signature_digest_sign_final_fn
    awslc_prov_ecdsa_digest_sign_final;
static OSSL_FUNC_signature_digest_verify_init_fn
    awslc_prov_ecdsa_digest_verify_init;
static OSSL_FUNC_signature_digest_verify_final_fn
    awslc_prov_ecdsa_digest_verify_final;
static OSSL_FUNC_signature_get_ctx_params_fn awslc_prov_ecdsa_get_ctx_params;
static OSSL_FUNC_signature_gettable_ctx_params_fn
    awslc_prov_ecdsa_gettable_ctx_params;
static OSSL_FUNC_signature_set_ctx_params_fn awslc_prov_ecdsa_set_ctx_params;
static OSSL_FUNC_signature_settable_ctx_params_fn
    awslc_prov_ecdsa_settable_ctx_params;

// Whether the digest is fixed: a digest operation names it at init.
static int awslc_prov_ecdsa_digest_fixed(const AWSLC_PROV_ECDSA_CTX *ctx) {
  return ctx->sig != NULL && awslc_prov_be_signature_operation_is_digest(
                                 awslc_prov_be_signature_operation(ctx->sig));
}

static void *awslc_prov_ecdsa_newctx(void *provctx, const char *propq) {
  AWSLC_PROV_ECDSA_CTX *ctx = NULL;
  AWSLC_PROV_CALL call;

  // The digests are AWS-LC's own, so there is nothing to fetch with |propq|.
  (void)propq;
  awslc_prov_call_begin(&call, provctx);
  ctx = awslc_prov_zalloc(sizeof(*ctx));
  if (!AWSLC_PROV_CALL_END(&call, ctx != NULL, AWSLC_PROV_ECDSA_NAME)) {
    return NULL;
  }
  ctx->provctx = (AWSLC_PROV_CTX *)provctx;
  return ctx;
}

static void awslc_prov_ecdsa_freectx(void *vctx) {
  AWSLC_PROV_ECDSA_CTX *ctx = (AWSLC_PROV_ECDSA_CTX *)vctx;

  if (ctx == NULL) {
    return;
  }
  awslc_prov_be_signature_free(ctx->sig);
  awslc_prov_be_ec_free(ctx->ec);
  awslc_prov_signature_verdict_free(ctx->verdict);
  awslc_prov_clear_free(ctx, sizeof(*ctx));
}

static void *awslc_prov_ecdsa_dupctx(void *vctx) {
  const AWSLC_PROV_ECDSA_CTX *ctx = (const AWSLC_PROV_ECDSA_CTX *)vctx;
  AWSLC_PROV_ECDSA_CTX *copy = NULL;
  AWSLC_PROV_CALL call;
  int ok = 0;

  if (ctx == NULL) {
    return NULL;
  }
  awslc_prov_call_begin(&call, ctx->provctx);
  copy = awslc_prov_zalloc(sizeof(*copy));
  if (copy != NULL) {
    *copy = *ctx;
    copy->ec = NULL;
    copy->sig = NULL;
    awslc_prov_signature_verdict_up_ref(copy->verdict);
    if (ctx->ec == NULL || awslc_prov_be_ec_up_ref(ctx->ec)) {
      copy->ec = ctx->ec;
      copy->sig = awslc_prov_be_signature_dup(ctx->sig);
      ok = ctx->sig == NULL || copy->sig != NULL;
    }
  }
  if (!AWSLC_PROV_CALL_END(&call, ok, AWSLC_PROV_ECDSA_NAME)) {
    awslc_prov_ecdsa_freectx(copy);
    return NULL;
  }
  return copy;
}

typedef struct {
  const char *digest;
  const OSSL_PARAM *digest_size_param;
  size_t digest_size;
} AWSLC_PROV_ECDSA_PARAMS;

// Reads |params| into |out| without touching AWS-LC. When |digest_fixed|, a
// digest parameter must name |fixed_digest|, the one the operation started
// with.
static int awslc_prov_ecdsa_parse_params(const AWSLC_PROV_CTX *provctx,
                                         const OSSL_PARAM params[],
                                         int digest_fixed,
                                         const char *fixed_digest,
                                         AWSLC_PROV_ECDSA_PARAMS *out) {
  const OSSL_PARAM *p = NULL;
  unsigned int nonce_type = 0;

  awslc_prov_cleanse(out, sizeof(*out));
  if (params == NULL) {
    return 1;
  }
  // AWS-LC picks the nonce at random, which is type 0. It has no RFC 6979.
  p = OSSL_PARAM_locate_const(params, OSSL_SIGNATURE_PARAM_NONCE_TYPE);
  if (p != NULL && (!OSSL_PARAM_get_uint(p, &nonce_type) || nonce_type != 0)) {
    AWSLC_PROV_ERROR_RAISE(provctx, AWSLC_PROV_R_INVALID_PARAMETER, p->key);
    return 0;
  }
  out->digest_size_param =
      OSSL_PARAM_locate_const(params, OSSL_SIGNATURE_PARAM_DIGEST_SIZE);
  if (out->digest_size_param != NULL &&
      !OSSL_PARAM_get_size_t(out->digest_size_param, &out->digest_size)) {
    AWSLC_PROV_ERROR_RAISE(provctx, AWSLC_PROV_R_INVALID_PARAMETER,
                           OSSL_SIGNATURE_PARAM_DIGEST_SIZE);
    return 0;
  }
  if (!awslc_prov_param_get_digest(
          provctx, OSSL_PARAM_locate_const(params, OSSL_SIGNATURE_PARAM_DIGEST),
          &out->digest)) {
    return 0;
  }
  if (out->digest != NULL && digest_fixed) {
    if (fixed_digest == NULL || strcmp(out->digest, fixed_digest) != 0) {
      AWSLC_PROV_ERROR_RAISE(provctx, AWSLC_PROV_R_INVALID_PARAMETER,
                             OSSL_SIGNATURE_PARAM_DIGEST);
      return 0;
    }
    out->digest = NULL;
  }
  return 1;
}

// Applies |params| to |sig| inside the caller's bracket. On failure |*step|
// names the parameter refused.
static int awslc_prov_ecdsa_apply_params(void *sig,
                                         const AWSLC_PROV_ECDSA_PARAMS *params,
                                         const char **step) {
  if (params->digest != NULL) {
    *step = OSSL_SIGNATURE_PARAM_DIGEST;
    if (!awslc_prov_be_ecdsa_set_digest(sig, params->digest)) {
      return 0;
    }
  }
  if (params->digest_size_param != NULL) {
    *step = OSSL_SIGNATURE_PARAM_DIGEST_SIZE;
    if (!awslc_prov_be_ecdsa_set_digest_size(sig, params->digest_size)) {
      return 0;
    }
  }
  return 1;
}

static int awslc_prov_ecdsa_set_ctx_params(void *vctx,
                                           const OSSL_PARAM params[]) {
  AWSLC_PROV_ECDSA_CTX *ctx = (AWSLC_PROV_ECDSA_CTX *)vctx;
  AWSLC_PROV_ECDSA_PARAMS parsed;
  void *staged = NULL;
  AWSLC_PROV_SIGNATURE_VERDICT *verdict = NULL;
  const char *step = AWSLC_PROV_ECDSA_NAME;
  AWSLC_PROV_CALL call;
  int ok = 0;

  if (ctx == NULL) {
    return 0;
  }
  if (params == NULL || params[0].key == NULL) {
    return 1;
  }
  if (ctx->sig == NULL) {
    AWSLC_PROV_ERROR_RAISE(ctx->provctx, AWSLC_PROV_R_INVALID_PARAMETER,
                           AWSLC_PROV_ECDSA_NAME);
    return 0;
  }
  if (!awslc_prov_ecdsa_parse_params(
          ctx->provctx, params, awslc_prov_ecdsa_digest_fixed(ctx),
          awslc_prov_be_signature_digest(ctx->sig), &parsed)) {
    return 0;
  }

  awslc_prov_call_begin(&call, ctx->provctx);
  staged = awslc_prov_be_signature_dup(ctx->sig);
  verdict = awslc_prov_signature_verdict_new(
      awslc_prov_signature_verdict_approved(ctx->verdict));
  ok = staged != NULL && verdict != NULL &&
       awslc_prov_ecdsa_apply_params(staged, &parsed, &step);
  if (!AWSLC_PROV_CALL_END(&call, ok, step)) {
    awslc_prov_be_signature_free(staged);
    awslc_prov_signature_verdict_free(verdict);
    return 0;
  }
  awslc_prov_be_signature_free(ctx->sig);
  ctx->sig = staged;
  awslc_prov_signature_verdict_free(ctx->verdict);
  ctx->verdict = verdict;
  return 1;
}

static const OSSL_PARAM *awslc_prov_ecdsa_settable_ctx_params(void *vctx,
                                                              void *provctx) {
  const AWSLC_PROV_ECDSA_CTX *ctx = (const AWSLC_PROV_ECDSA_CTX *)vctx;

  (void)provctx;
  if (ctx != NULL && awslc_prov_ecdsa_digest_fixed(ctx)) {
    return awslc_prov_ecdsa_settable_fixed_digest;
  }
  return awslc_prov_ecdsa_settable;
}

static int awslc_prov_ecdsa_get_ctx_params(void *vctx, OSSL_PARAM params[]) {
  AWSLC_PROV_ECDSA_CTX *ctx = (AWSLC_PROV_ECDSA_CTX *)vctx;
  const char *digest = NULL;
  AWSLC_PROV_CALL call;
  int ok = 1;

  if (ctx == NULL) {
    return 0;
  }
  if (!awslc_prov_param_set_int(
          ctx->provctx, params, OSSL_SIGNATURE_PARAM_FIPS_APPROVED_INDICATOR,
          awslc_prov_signature_verdict_approved(ctx->verdict))) {
    return 0;
  }
  if (ctx->sig == NULL) {
    return 1;
  }

  awslc_prov_call_begin(&call, ctx->provctx);
  // OSSL_SIGNATURE_PARAM_ALGORITHM_ID is the DER-encoded AlgorithmIdentifier
  // X.509 and CMS sign under.
  if (OSSL_PARAM_locate(params, OSSL_SIGNATURE_PARAM_ALGORITHM_ID) != NULL) {
    unsigned char aid[AWSLC_PROV_ECDSA_MAX_ALGORITHM_ID_LEN];
    size_t aid_len = 0;

    if (!awslc_prov_be_ecdsa_algorithm_id(ctx->sig, aid, &aid_len)) {
      return AWSLC_PROV_CALL_END(&call, 0, OSSL_SIGNATURE_PARAM_ALGORITHM_ID);
    }
    ok = awslc_prov_param_set_octet_string(
        ctx->provctx, params, OSSL_SIGNATURE_PARAM_ALGORITHM_ID, aid, aid_len);
  }
  digest = awslc_prov_be_signature_digest(ctx->sig);
  ok = ok &&
       awslc_prov_param_set_utf8_string(ctx->provctx, params,
                                        OSSL_SIGNATURE_PARAM_DIGEST,
                                        digest == NULL ? "" : digest) &&
       awslc_prov_param_set_size_t(ctx->provctx, params,
                                   OSSL_SIGNATURE_PARAM_DIGEST_SIZE,
                                   awslc_prov_be_ecdsa_digest_size(ctx->sig)) &&
       awslc_prov_param_set_uint(ctx->provctx, params,
                                 OSSL_SIGNATURE_PARAM_NONCE_TYPE, 0);
  // A failed set raised its own error; AWS-LC's queue is only cleared.
  (void)AWSLC_PROV_CALL_END(&call, 1, NULL);
  return ok;
}

static const OSSL_PARAM *awslc_prov_ecdsa_gettable_ctx_params(void *vctx,
                                                              void *provctx) {
  (void)vctx;
  (void)provctx;
  return awslc_prov_ecdsa_gettable;
}

// Starts |operation| over |provkey|, or over the key of the previous init when
// |provkey| is NULL. On failure the context keeps its previous operation.
static int awslc_prov_ecdsa_init(AWSLC_PROV_ECDSA_CTX *ctx, void *provkey,
                                 AWSLC_PROV_SIGNATURE_OPERATION operation,
                                 const char *digest,
                                 const OSSL_PARAM params[]) {
  const AWSLC_PROV_EC_KEY *key = (const AWSLC_PROV_EC_KEY *)provkey;
  const int digest_op = awslc_prov_be_signature_operation_is_digest(operation);
  AWSLC_PROV_ECDSA_PARAMS parsed;
  void *ec = NULL;
  void *staged = NULL;
  AWSLC_PROV_SIGNATURE_VERDICT *verdict = NULL;
  const char *step = AWSLC_PROV_ECDSA_NAME;
  AWSLC_PROV_CALL call;
  int ok = 0;

  if (ctx == NULL) {
    return 0;
  }
  // A key with only its curve has nothing to sign or verify with.
  if ((key == NULL && ctx->ec == NULL) || (key != NULL && key->ec == NULL)) {
    AWSLC_PROV_ERROR_RAISE(ctx->provctx, AWSLC_PROV_R_INVALID_PARAMETER,
                           AWSLC_PROV_ECDSA_NAME);
    return 0;
  }
  if (digest != NULL) {
    if ((digest = awslc_prov_digest_canonical_name(digest)) == NULL) {
      AWSLC_PROV_ERROR_RAISE(ctx->provctx, AWSLC_PROV_R_INVALID_PARAMETER,
                             OSSL_SIGNATURE_PARAM_DIGEST);
      return 0;
    }
  } else if (digest_op &&
             !awslc_prov_param_get_digest(
                 ctx->provctx,
                 OSSL_PARAM_locate_const(params, OSSL_SIGNATURE_PARAM_DIGEST),
                 &digest)) {
    return 0;
  }
  if (!awslc_prov_ecdsa_parse_params(ctx->provctx, params, digest_op, digest,
                                     &parsed)) {
    return 0;
  }

  awslc_prov_call_begin(&call, ctx->provctx);
  ec = key != NULL ? key->ec : ctx->ec;
  if (key != NULL && !awslc_prov_be_ec_up_ref(ec)) {
    return AWSLC_PROV_CALL_END(&call, 0, AWSLC_PROV_ECDSA_NAME);
  }
  staged = awslc_prov_be_ecdsa_new(ec, operation, digest);
  verdict =
      awslc_prov_signature_verdict_new(awslc_prov_ctx_is_fips(ctx->provctx));
  ok = staged != NULL && verdict != NULL &&
       awslc_prov_ecdsa_apply_params(staged, &parsed, &step);
  if (!AWSLC_PROV_CALL_END(&call, ok, step)) {
    awslc_prov_be_signature_free(staged);
    awslc_prov_signature_verdict_free(verdict);
    if (key != NULL) {
      awslc_prov_be_ec_free(ec);
    }
    return 0;
  }
  awslc_prov_be_signature_free(ctx->sig);
  ctx->sig = staged;
  awslc_prov_signature_verdict_free(ctx->verdict);
  ctx->verdict = verdict;
  if (key != NULL) {
    awslc_prov_be_ec_free(ctx->ec);
    ctx->ec = ec;
    ctx->curve = key->curve;
  }
  return 1;
}

static int awslc_prov_ecdsa_sign_init(void *vctx, void *provkey,
                                      const OSSL_PARAM params[]) {
  return awslc_prov_ecdsa_init((AWSLC_PROV_ECDSA_CTX *)vctx, provkey,
                               AWSLC_PROV_SIGNATURE_SIGN, NULL, params);
}

static int awslc_prov_ecdsa_verify_init(void *vctx, void *provkey,
                                        const OSSL_PARAM params[]) {
  return awslc_prov_ecdsa_init((AWSLC_PROV_ECDSA_CTX *)vctx, provkey,
                               AWSLC_PROV_SIGNATURE_VERIFY, NULL, params);
}

static int awslc_prov_ecdsa_digest_sign_init(void *vctx, const char *mdname,
                                             void *provkey,
                                             const OSSL_PARAM params[]) {
  return awslc_prov_ecdsa_init((AWSLC_PROV_ECDSA_CTX *)vctx, provkey,
                               AWSLC_PROV_SIGNATURE_DIGEST_SIGN, mdname,
                               params);
}

static int awslc_prov_ecdsa_digest_verify_init(void *vctx, const char *mdname,
                                               void *provkey,
                                               const OSSL_PARAM params[]) {
  return awslc_prov_ecdsa_init((AWSLC_PROV_ECDSA_CTX *)vctx, provkey,
                               AWSLC_PROV_SIGNATURE_DIGEST_VERIFY, mdname,
                               params);
}

static int awslc_prov_ecdsa_ready(const AWSLC_PROV_ECDSA_CTX *ctx) {
  if (ctx == NULL) {
    return 0;
  }
  if (ctx->sig == NULL) {
    AWSLC_PROV_ERROR_RAISE(ctx->provctx, AWSLC_PROV_R_INVALID_PARAMETER,
                           AWSLC_PROV_ECDSA_NAME);
    return 0;
  }
  return 1;
}

// AWS-LC signs |tbs| whatever its length, so it is held to the digest here.
static int awslc_prov_ecdsa_check_tbs(const AWSLC_PROV_ECDSA_CTX *ctx,
                                      size_t tbslen) {
  const size_t digest_size = awslc_prov_be_ecdsa_digest_size(ctx->sig);

  if (digest_size != 0 && tbslen != digest_size) {
    AWSLC_PROV_ERROR_RAISE(ctx->provctx, AWSLC_PROV_R_INVALID_PARAMETER,
                           OSSL_SIGNATURE_PARAM_DIGEST_SIZE);
    return 0;
  }
  return 1;
}

// Both sign slots; a |digest_op| ignores |tbs|. AWS-LC signs into |raw|
// because a caller's buffer has the size the key manager reports, which on
// P-521 is shorter than AWS-LC accepts.
static int awslc_prov_ecdsa_do_sign(AWSLC_PROV_ECDSA_CTX *ctx, int digest_op,
                                    unsigned char *sig, size_t *siglen,
                                    size_t sigsize, const unsigned char *tbs,
                                    size_t tbslen) {
  const size_t max_len = awslc_prov_be_ec_max_signature_len(ctx->curve);
  unsigned char raw[AWSLC_PROV_ECDSA_MAX_SIGNATURE_LEN];
  size_t raw_len = 0;
  AWSLC_PROV_CALL call;
  int approved = 1;
  int ok = 0;

  if (sig == NULL) {
    *siglen = max_len;
    return 1;
  }
  if (sigsize < max_len) {
    AWSLC_PROV_ERROR_RAISE(ctx->provctx, AWSLC_PROV_R_OUTPUT_BUFFER_TOO_SMALL,
                           AWSLC_PROV_ECDSA_NAME);
    return 0;
  }
  awslc_prov_call_begin(&call, ctx->provctx);
  if (digest_op) {
    ok = awslc_prov_be_signature_sign_final(ctx->sig, raw, &raw_len,
                                            sizeof(raw));
    ok = AWSLC_PROV_CALL_END_CHECK_APPROVED(
        &call, ok, AWSLC_PROV_ECDSA_NAME, AWSLC_PROV_SIGN_OPERATION_DESCRIPTION,
        &approved);
  } else {
    ok = awslc_prov_be_signature_sign(ctx->sig, raw, &raw_len, sizeof(raw), tbs,
                                      tbslen);
    ok = AWSLC_PROV_CALL_END_UNAPPROVED(&call, ok, AWSLC_PROV_ECDSA_NAME,
                                        AWSLC_PROV_SIGN_OPERATION_DESCRIPTION,
                                        &approved);
  }
  awslc_prov_signature_verdict_record(ctx->verdict, approved);
  if (ok) {
    memcpy(sig, raw, raw_len);
    *siglen = raw_len;
  }
  awslc_prov_cleanse(raw, sizeof(raw));
  return ok;
}

static int awslc_prov_ecdsa_sign_op(void *vctx, unsigned char *sig,
                                    size_t *siglen, size_t sigsize,
                                    const unsigned char *tbs, size_t tbslen) {
  AWSLC_PROV_ECDSA_CTX *ctx = (AWSLC_PROV_ECDSA_CTX *)vctx;

  if (!awslc_prov_ecdsa_ready(ctx) ||
      (sig != NULL && !awslc_prov_ecdsa_check_tbs(ctx, tbslen))) {
    return 0;
  }
  return awslc_prov_ecdsa_do_sign(ctx, 0, sig, siglen, sigsize, tbs, tbslen);
}

static int awslc_prov_ecdsa_verify_op(void *vctx, const unsigned char *sig,
                                      size_t siglen, const unsigned char *tbs,
                                      size_t tbslen) {
  AWSLC_PROV_ECDSA_CTX *ctx = (AWSLC_PROV_ECDSA_CTX *)vctx;
  AWSLC_PROV_CALL call;
  int approved = 1;
  int ok = 0;

  if (!awslc_prov_ecdsa_ready(ctx) ||
      !awslc_prov_ecdsa_check_tbs(ctx, tbslen)) {
    return 0;
  }
  awslc_prov_call_begin(&call, ctx->provctx);
  ok = awslc_prov_be_signature_verify(ctx->sig, sig, siglen, tbs, tbslen);
  ok = AWSLC_PROV_CALL_END_UNAPPROVED(&call, ok, AWSLC_PROV_ECDSA_NAME,
                                      AWSLC_PROV_VERIFY_OPERATION_DESCRIPTION,
                                      &approved);
  awslc_prov_signature_verdict_record(ctx->verdict, approved);
  return ok;
}

static int awslc_prov_ecdsa_digest_update(void *vctx, const unsigned char *data,
                                          size_t datalen) {
  AWSLC_PROV_ECDSA_CTX *ctx = (AWSLC_PROV_ECDSA_CTX *)vctx;
  AWSLC_PROV_CALL call;

  if (!awslc_prov_ecdsa_ready(ctx)) {
    return 0;
  }
  if (datalen == 0) {
    return 1;
  }
  awslc_prov_call_begin(&call, ctx->provctx);
  return AWSLC_PROV_CALL_END(
      &call, awslc_prov_be_signature_update(ctx->sig, data, datalen),
      AWSLC_PROV_ECDSA_NAME);
}

static int awslc_prov_ecdsa_digest_sign_final(void *vctx, unsigned char *sig,
                                              size_t *siglen, size_t sigsize) {
  AWSLC_PROV_ECDSA_CTX *ctx = (AWSLC_PROV_ECDSA_CTX *)vctx;

  return awslc_prov_ecdsa_ready(ctx) &&
         awslc_prov_ecdsa_do_sign(ctx, 1, sig, siglen, sigsize, NULL, 0);
}

static int awslc_prov_ecdsa_digest_verify_final(void *vctx,
                                                const unsigned char *sig,
                                                size_t siglen) {
  AWSLC_PROV_ECDSA_CTX *ctx = (AWSLC_PROV_ECDSA_CTX *)vctx;
  AWSLC_PROV_CALL call;
  int approved = 1;
  int ok = 0;

  if (!awslc_prov_ecdsa_ready(ctx)) {
    return 0;
  }
  awslc_prov_call_begin(&call, ctx->provctx);
  ok = awslc_prov_be_signature_verify_final(ctx->sig, sig, siglen);
  ok = AWSLC_PROV_CALL_END_CHECK_APPROVED(
      &call, ok, AWSLC_PROV_ECDSA_NAME, AWSLC_PROV_VERIFY_OPERATION_DESCRIPTION,
      &approved);
  awslc_prov_signature_verdict_record(ctx->verdict, approved);
  return ok;
}

const OSSL_DISPATCH awslc_prov_ecdsa_signature_functions[] = {
    {OSSL_FUNC_SIGNATURE_NEWCTX, (void (*)(void))awslc_prov_ecdsa_newctx},
    {OSSL_FUNC_SIGNATURE_SIGN_INIT, (void (*)(void))awslc_prov_ecdsa_sign_init},
    {OSSL_FUNC_SIGNATURE_SIGN, (void (*)(void))awslc_prov_ecdsa_sign_op},
    {OSSL_FUNC_SIGNATURE_VERIFY_INIT,
     (void (*)(void))awslc_prov_ecdsa_verify_init},
    {OSSL_FUNC_SIGNATURE_VERIFY, (void (*)(void))awslc_prov_ecdsa_verify_op},
    {OSSL_FUNC_SIGNATURE_DIGEST_SIGN_INIT,
     (void (*)(void))awslc_prov_ecdsa_digest_sign_init},
    {OSSL_FUNC_SIGNATURE_DIGEST_SIGN_UPDATE,
     (void (*)(void))awslc_prov_ecdsa_digest_update},
    {OSSL_FUNC_SIGNATURE_DIGEST_SIGN_FINAL,
     (void (*)(void))awslc_prov_ecdsa_digest_sign_final},
    {OSSL_FUNC_SIGNATURE_DIGEST_VERIFY_INIT,
     (void (*)(void))awslc_prov_ecdsa_digest_verify_init},
    {OSSL_FUNC_SIGNATURE_DIGEST_VERIFY_UPDATE,
     (void (*)(void))awslc_prov_ecdsa_digest_update},
    {OSSL_FUNC_SIGNATURE_DIGEST_VERIFY_FINAL,
     (void (*)(void))awslc_prov_ecdsa_digest_verify_final},
    {OSSL_FUNC_SIGNATURE_FREECTX, (void (*)(void))awslc_prov_ecdsa_freectx},
    {OSSL_FUNC_SIGNATURE_DUPCTX, (void (*)(void))awslc_prov_ecdsa_dupctx},
    {OSSL_FUNC_SIGNATURE_GET_CTX_PARAMS,
     (void (*)(void))awslc_prov_ecdsa_get_ctx_params},
    {OSSL_FUNC_SIGNATURE_GETTABLE_CTX_PARAMS,
     (void (*)(void))awslc_prov_ecdsa_gettable_ctx_params},
    {OSSL_FUNC_SIGNATURE_SET_CTX_PARAMS,
     (void (*)(void))awslc_prov_ecdsa_set_ctx_params},
    {OSSL_FUNC_SIGNATURE_SETTABLE_CTX_PARAMS,
     (void (*)(void))awslc_prov_ecdsa_settable_ctx_params},
    OSSL_DISPATCH_END};
