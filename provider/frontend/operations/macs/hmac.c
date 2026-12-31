// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

// Front side: HMAC dispatch slots and OSSL_PARAM plumbing.

#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/params.h>

#include <string.h>

#include "boundary.h"
#include "boundary/operations/hmac.h"
#include "frontend/operations/hmac.h"
#include "frontend/provider.h"
#include "frontend/utils.h"

#define AWSLC_PROV_HMAC_NAME "HMAC"

// The MAC of a received TLS CBC record that was not encrypted then MACed. The
// record is not authenticated yet, so the length of its data is secret, and
// AWS-LC computes the MAC in one call that hides it.
typedef struct {
  // The length of the record with its MAC and padding, or 0 to stream.
  size_t record_len;
  // A copy of the key, unless it is longer than |key|. TLS's are digest-sized.
  unsigned char key[EVP_MAX_MD_SIZE];
  size_t key_len;
  unsigned char header[13];
  int header_set;
  unsigned char mac[EVP_MAX_MD_SIZE];
  size_t mac_len;
} AWSLC_PROV_HMAC_TLS_RECORD;

typedef struct {
  AWSLC_PROV_CTX *provctx;
  // AWS-LC's HMAC_CTX, which keeps the digest it was keyed with.
  void *state;
  // The digest to use with the next key, as its canonical name, or NULL.
  const char *digest;
  // Whether |state| holds a key set with |digest|.
  int key_set;
  AWSLC_PROV_HMAC_TLS_RECORD tls;
  int fips_approved;
} AWSLC_PROV_HMAC_CTX;

static const OSSL_PARAM awslc_prov_hmac_gettable_ctx[] = {
    OSSL_PARAM_size_t(OSSL_MAC_PARAM_SIZE, NULL),
    OSSL_PARAM_size_t(OSSL_MAC_PARAM_BLOCK_SIZE, NULL),
    OSSL_PARAM_int(OSSL_MAC_PARAM_FIPS_APPROVED_INDICATOR, NULL),
    OSSL_PARAM_END};

static const OSSL_PARAM awslc_prov_hmac_settable_ctx[] = {
    OSSL_PARAM_utf8_string(OSSL_MAC_PARAM_DIGEST, NULL, 0),
    OSSL_PARAM_octet_string(OSSL_MAC_PARAM_KEY, NULL, 0),
    OSSL_PARAM_size_t(OSSL_MAC_PARAM_TLS_DATA_SIZE, NULL), OSSL_PARAM_END};

static OSSL_FUNC_mac_newctx_fn awslc_prov_hmac_newctx;
static OSSL_FUNC_mac_freectx_fn awslc_prov_hmac_freectx;
static OSSL_FUNC_mac_dupctx_fn awslc_prov_hmac_dupctx;
static OSSL_FUNC_mac_init_fn awslc_prov_hmac_init_op;
static OSSL_FUNC_mac_update_fn awslc_prov_hmac_update_op;
static OSSL_FUNC_mac_final_fn awslc_prov_hmac_final_op;
static OSSL_FUNC_mac_get_ctx_params_fn awslc_prov_hmac_get_ctx_params;
static OSSL_FUNC_mac_gettable_ctx_params_fn awslc_prov_hmac_gettable_ctx_params;
static OSSL_FUNC_mac_set_ctx_params_fn awslc_prov_hmac_set_ctx_params;
static OSSL_FUNC_mac_settable_ctx_params_fn awslc_prov_hmac_settable_ctx_params;

static void *awslc_prov_hmac_newctx(void *provctx) {
  AWSLC_PROV_HMAC_CTX *ctx = NULL;
  AWSLC_PROV_CALL call;

  awslc_prov_call_begin(&call, provctx);
  ctx = awslc_prov_zalloc(sizeof(*ctx));
  if (ctx != NULL) {
    ctx->state = awslc_prov_be_hmac_new();
  }
  if (!AWSLC_PROV_CALL_END(&call, ctx != NULL && ctx->state != NULL,
                           AWSLC_PROV_HMAC_NAME)) {
    awslc_prov_hmac_freectx(ctx);
    return NULL;
  }
  ctx->provctx = (AWSLC_PROV_CTX *)provctx;
  ctx->fips_approved = awslc_prov_ctx_is_fips(ctx->provctx);
  return ctx;
}

static void awslc_prov_hmac_freectx(void *vctx) {
  AWSLC_PROV_HMAC_CTX *ctx = (AWSLC_PROV_HMAC_CTX *)vctx;

  if (ctx == NULL) {
    return;
  }
  awslc_prov_be_hmac_free(ctx->state);
  awslc_prov_clear_free(ctx, sizeof(*ctx));
}

static void *awslc_prov_hmac_dupctx(void *vctx) {
  const AWSLC_PROV_HMAC_CTX *ctx = (const AWSLC_PROV_HMAC_CTX *)vctx;
  AWSLC_PROV_HMAC_CTX *copy = NULL;
  AWSLC_PROV_CALL call;

  if (ctx == NULL) {
    return NULL;
  }
  awslc_prov_call_begin(&call, ctx->provctx);
  copy = awslc_prov_zalloc(sizeof(*copy));
  if (copy != NULL) {
    *copy = *ctx;
    copy->state = awslc_prov_be_hmac_dup(ctx->state);
  }
  if (!AWSLC_PROV_CALL_END(&call, copy != NULL && copy->state != NULL,
                           AWSLC_PROV_HMAC_NAME)) {
    awslc_prov_hmac_freectx(copy);
    return NULL;
  }
  return copy;
}

// Reads the digest and the TLS record length into |ctx|, which keeps its own
// when there is none, and the key into |*key| and |*keylen|. |*key| is NULL
// when there is none. OSSL_MAC_PARAM_PROPERTIES is ignored: the digests are
// AWS-LC's, not fetched.
static int awslc_prov_hmac_read_params(AWSLC_PROV_HMAC_CTX *ctx,
                                       const OSSL_PARAM params[],
                                       const unsigned char **key,
                                       size_t *keylen) {
  const char *digest = ctx->digest;
  const OSSL_PARAM *record_len =
      OSSL_PARAM_locate_const(params, OSSL_MAC_PARAM_TLS_DATA_SIZE);

  if (record_len != NULL &&
      !OSSL_PARAM_get_size_t(record_len, &ctx->tls.record_len)) {
    AWSLC_PROV_ERROR_RAISE(ctx->provctx, AWSLC_PROV_R_INVALID_PARAMETER,
                           OSSL_MAC_PARAM_TLS_DATA_SIZE);
    return 0;
  }
  if (!awslc_prov_param_get_digest(
          ctx->provctx, OSSL_PARAM_locate_const(params, OSSL_MAC_PARAM_DIGEST),
          &digest)) {
    return 0;
  }
  // Canonical names are static, so a different pointer is a different digest.
  if (digest != ctx->digest) {
    ctx->digest = digest;
    ctx->key_set = 0;
  }

  return awslc_prov_param_get_octets(
      ctx->provctx, OSSL_PARAM_locate_const(params, OSSL_MAC_PARAM_KEY), key,
      keylen);
}

// AWS-LC would carry on under the previous digest after a change without a key.
static int awslc_prov_hmac_ready(const AWSLC_PROV_HMAC_CTX *ctx) {
  if (!ctx->key_set) {
    AWSLC_PROV_ERROR_RAISE(ctx->provctx, AWSLC_PROV_R_INVALID_PARAMETER,
                           OSSL_MAC_PARAM_KEY);
    return 0;
  }
  return 1;
}

// Starts a MAC with |key| or, when it is NULL, with the key already set.
static int awslc_prov_hmac_start(AWSLC_PROV_HMAC_CTX *ctx,
                                 const unsigned char *key, size_t keylen) {
  AWSLC_PROV_CALL call;

  if (key == NULL && !awslc_prov_hmac_ready(ctx)) {
    return 0;
  }
  if (ctx->digest == NULL) {
    AWSLC_PROV_ERROR_RAISE(ctx->provctx, AWSLC_PROV_R_INVALID_PARAMETER,
                           OSSL_MAC_PARAM_DIGEST);
    return 0;
  }
  awslc_prov_call_begin(&call, ctx->provctx);
  int ok = key == NULL
               ? awslc_prov_be_hmac_restart(ctx->state)
               : awslc_prov_be_hmac_init(ctx->state, ctx->digest, key, keylen);
  if (!AWSLC_PROV_CALL_END(&call, ok, AWSLC_PROV_HMAC_NAME)) {
    return 0;
  }
  ctx->key_set = 1;
  if (key != NULL) {
    ctx->tls.key_len = keylen;
    if (keylen <= sizeof(ctx->tls.key)) {
      memcpy(ctx->tls.key, key, keylen);
    }
  }
  ctx->tls.header_set = 0;
  ctx->tls.mac_len = 0;
  ctx->fips_approved = awslc_prov_ctx_is_fips(ctx->provctx);
  return 1;
}

static int awslc_prov_hmac_init_op(void *vctx, const unsigned char *key,
                                   size_t keylen, const OSSL_PARAM params[]) {
  AWSLC_PROV_HMAC_CTX *ctx = (AWSLC_PROV_HMAC_CTX *)vctx;
  const unsigned char *param_key = NULL;
  size_t param_keylen = 0;

  if (ctx == NULL ||
      !awslc_prov_hmac_read_params(ctx, params, &param_key, &param_keylen)) {
    return 0;
  }
  if (key == NULL) {
    key = param_key;
    keylen = param_keylen;
  }
  return awslc_prov_hmac_start(ctx, key, keylen);
}

// libssl updates with the record's header and then with its data, whose MAC and
// padding still follow it in the buffer. |inl| of the data is secret.
static int awslc_prov_hmac_tls_update(AWSLC_PROV_HMAC_CTX *ctx,
                                      const unsigned char *in, size_t inl) {
  AWSLC_PROV_HMAC_TLS_RECORD *tls = &ctx->tls;
  AWSLC_PROV_CALL call;

  if (!tls->header_set) {
    if (in == NULL || inl != sizeof(tls->header) ||
        tls->key_len > sizeof(tls->key)) {
      AWSLC_PROV_ERROR_RAISE(ctx->provctx, AWSLC_PROV_R_INVALID_PARAMETER,
                             OSSL_MAC_PARAM_TLS_DATA_SIZE);
      return 0;
    }
    memcpy(tls->header, in, inl);
    tls->header_set = 1;
    return 1;
  }
  awslc_prov_call_begin(&call, ctx->provctx);
  int ok = awslc_prov_be_hmac_tls_record(ctx->digest, tls->key, tls->key_len,
                                         tls->header, in, inl, tls->record_len,
                                         tls->mac, &tls->mac_len);
  // This completes the MAC. Final only copies it out.
  if (!AWSLC_PROV_CALL_END_CHECK_APPROVED(&call, ok, AWSLC_PROV_HMAC_NAME,
                                          AWSLC_PROV_MAC_OPERATION_DESCRIPTION,
                                          &ctx->fips_approved)) {
    tls->mac_len = 0;
    return 0;
  }
  return 1;
}

static int awslc_prov_hmac_update_op(void *vctx, const unsigned char *in,
                                     size_t inl) {
  AWSLC_PROV_HMAC_CTX *ctx = (AWSLC_PROV_HMAC_CTX *)vctx;
  AWSLC_PROV_CALL call;

  if (ctx == NULL || !awslc_prov_hmac_ready(ctx)) {
    return 0;
  }
  if (ctx->tls.record_len != 0) {
    return awslc_prov_hmac_tls_update(ctx, in, inl);
  }
  awslc_prov_call_begin(&call, ctx->provctx);
  int ok = awslc_prov_be_hmac_update(ctx->state, in, inl);
  return AWSLC_PROV_CALL_END(&call, ok, AWSLC_PROV_HMAC_NAME);
}

static int awslc_prov_hmac_final_op(void *vctx, unsigned char *out,
                                    size_t *outl, size_t outsize) {
  AWSLC_PROV_HMAC_CTX *ctx = (AWSLC_PROV_HMAC_CTX *)vctx;
  size_t produced = 0;
  AWSLC_PROV_CALL call;

  if (ctx == NULL || !awslc_prov_hmac_ready(ctx)) {
    return 0;
  }
  if (out == NULL || outl == NULL) {
    AWSLC_PROV_ERROR_RAISE(ctx->provctx, AWSLC_PROV_R_INVALID_PARAMETER,
                           AWSLC_PROV_HMAC_NAME);
    return 0;
  }
  if (ctx->tls.record_len != 0) {
    if (ctx->tls.mac_len == 0 || outsize < ctx->tls.mac_len) {
      AWSLC_PROV_ERROR_RAISE(ctx->provctx, AWSLC_PROV_R_INVALID_PARAMETER,
                             OSSL_MAC_PARAM_TLS_DATA_SIZE);
      return 0;
    }
    memcpy(out, ctx->tls.mac, ctx->tls.mac_len);
    *outl = ctx->tls.mac_len;
    return 1;
  }
  awslc_prov_call_begin(&call, ctx->provctx);
  int ok = awslc_prov_be_hmac_final(ctx->state, out, &produced, outsize);
  if (!ok && produced > outsize) {
    (void)AWSLC_PROV_CALL_END(&call, 1, NULL);
    AWSLC_PROV_ERROR_RAISE(ctx->provctx, AWSLC_PROV_R_OUTPUT_BUFFER_TOO_SMALL,
                           AWSLC_PROV_HMAC_NAME);
    return 0;
  }
  if (!AWSLC_PROV_CALL_END_CHECK_APPROVED(&call, ok, AWSLC_PROV_HMAC_NAME,
                                          AWSLC_PROV_MAC_OPERATION_DESCRIPTION,
                                          &ctx->fips_approved)) {
    awslc_prov_cleanse(out, produced);
    return 0;
  }
  *outl = produced;
  return 1;
}

static int awslc_prov_hmac_get_ctx_params(void *vctx, OSSL_PARAM params[]) {
  const AWSLC_PROV_HMAC_CTX *ctx = (const AWSLC_PROV_HMAC_CTX *)vctx;

  if (ctx == NULL) {
    return 0;
  }
  return awslc_prov_param_set_size_t(ctx->provctx, params, OSSL_MAC_PARAM_SIZE,
                                     awslc_prov_be_hmac_size(ctx->state)) &&
         awslc_prov_param_set_size_t(
             ctx->provctx, params, OSSL_MAC_PARAM_BLOCK_SIZE,
             awslc_prov_be_hmac_block_size(ctx->digest)) &&
         awslc_prov_param_set_int(ctx->provctx, params,
                                  OSSL_MAC_PARAM_FIPS_APPROVED_INDICATOR,
                                  ctx->fips_approved);
}

static const OSSL_PARAM *awslc_prov_hmac_gettable_ctx_params(void *vctx,
                                                             void *provctx) {
  (void)vctx;
  (void)provctx;
  return awslc_prov_hmac_gettable_ctx;
}

// A key set here starts a MAC with no init to follow: libssl updates straight
// after a session ticket callback has set the key and digest.
static int awslc_prov_hmac_set_ctx_params(void *vctx,
                                          const OSSL_PARAM params[]) {
  AWSLC_PROV_HMAC_CTX *ctx = (AWSLC_PROV_HMAC_CTX *)vctx;
  const unsigned char *key = NULL;
  size_t keylen = 0;

  if (ctx == NULL || !awslc_prov_hmac_read_params(ctx, params, &key, &keylen)) {
    return 0;
  }
  return key == NULL || awslc_prov_hmac_start(ctx, key, keylen);
}

static const OSSL_PARAM *awslc_prov_hmac_settable_ctx_params(void *vctx,
                                                             void *provctx) {
  (void)vctx;
  (void)provctx;
  return awslc_prov_hmac_settable_ctx;
}

const OSSL_DISPATCH awslc_prov_hmac_functions[] = {
    {OSSL_FUNC_MAC_NEWCTX, (void (*)(void))awslc_prov_hmac_newctx},
    {OSSL_FUNC_MAC_FREECTX, (void (*)(void))awslc_prov_hmac_freectx},
    {OSSL_FUNC_MAC_DUPCTX, (void (*)(void))awslc_prov_hmac_dupctx},
    {OSSL_FUNC_MAC_INIT, (void (*)(void))awslc_prov_hmac_init_op},
    {OSSL_FUNC_MAC_UPDATE, (void (*)(void))awslc_prov_hmac_update_op},
    {OSSL_FUNC_MAC_FINAL, (void (*)(void))awslc_prov_hmac_final_op},
    {OSSL_FUNC_MAC_GET_CTX_PARAMS,
     (void (*)(void))awslc_prov_hmac_get_ctx_params},
    {OSSL_FUNC_MAC_GETTABLE_CTX_PARAMS,
     (void (*)(void))awslc_prov_hmac_gettable_ctx_params},
    {OSSL_FUNC_MAC_SET_CTX_PARAMS,
     (void (*)(void))awslc_prov_hmac_set_ctx_params},
    {OSSL_FUNC_MAC_SETTABLE_CTX_PARAMS,
     (void (*)(void))awslc_prov_hmac_settable_ctx_params},
    OSSL_DISPATCH_END};
