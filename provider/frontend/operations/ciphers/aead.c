// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

// Front side: the AEAD cipher slots, over any algorithm whose row names an
// AWS-LC AEAD EVP_CIPHER.

#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/params.h>

#include "boundary.h"
#include "boundary/aead.h"
#include "boundary/ciphers.h"
#include "frontend/operations/ciphers/aead.h"
#include "frontend/provider.h"
#include "frontend/utils.h"

typedef struct {
  AWSLC_PROV_CTX *provctx;
  const AWSLC_PROV_CIPHER *cipher;
  void *state;
  int fips_approved;
  // The application vetoed the last message to finish, whose tag must not get
  // out.
  int vetoed;
} AWSLC_PROV_AEAD_CTX;

static const OSSL_PARAM awslc_prov_gcm_gettable_ctx[] = {
    OSSL_PARAM_size_t(OSSL_CIPHER_PARAM_KEYLEN, NULL),
    OSSL_PARAM_size_t(OSSL_CIPHER_PARAM_IVLEN, NULL),
    OSSL_PARAM_size_t(OSSL_CIPHER_PARAM_AEAD_TAGLEN, NULL),
    OSSL_PARAM_octet_string(OSSL_CIPHER_PARAM_IV, NULL, 0),
    OSSL_PARAM_octet_string(OSSL_CIPHER_PARAM_UPDATED_IV, NULL, 0),
    OSSL_PARAM_octet_string(OSSL_CIPHER_PARAM_AEAD_TAG, NULL, 0),
    OSSL_PARAM_size_t(OSSL_CIPHER_PARAM_AEAD_TLS1_AAD_PAD, NULL),
    OSSL_PARAM_octet_string(OSSL_CIPHER_PARAM_AEAD_TLS1_GET_IV_GEN, NULL, 0),
    OSSL_PARAM_uint(OSSL_CIPHER_PARAM_AEAD_IV_GENERATED, NULL),
    OSSL_PARAM_int(OSSL_CIPHER_PARAM_FIPS_APPROVED_INDICATOR, NULL),
    OSSL_PARAM_END};

static const OSSL_PARAM awslc_prov_gcm_settable_ctx[] = {
    OSSL_PARAM_size_t(OSSL_CIPHER_PARAM_AEAD_IVLEN, NULL),
    OSSL_PARAM_octet_string(OSSL_CIPHER_PARAM_AEAD_TAG, NULL, 0),
    OSSL_PARAM_octet_string(OSSL_CIPHER_PARAM_AEAD_TLS1_AAD, NULL, 0),
    OSSL_PARAM_octet_string(OSSL_CIPHER_PARAM_AEAD_TLS1_IV_FIXED, NULL, 0),
    OSSL_PARAM_octet_string(OSSL_CIPHER_PARAM_AEAD_TLS1_SET_IV_INV, NULL, 0),
    OSSL_PARAM_END};

// CCM and ChaCha20-Poly1305 count no IVs of their own, so they have neither the
// generator's parameters nor the peer's. OpenSSL's own CCM declares them and
// then ignores them.
static const OSSL_PARAM awslc_prov_aead_gettable_ctx[] = {
    OSSL_PARAM_size_t(OSSL_CIPHER_PARAM_KEYLEN, NULL),
    OSSL_PARAM_size_t(OSSL_CIPHER_PARAM_IVLEN, NULL),
    OSSL_PARAM_size_t(OSSL_CIPHER_PARAM_AEAD_TAGLEN, NULL),
    OSSL_PARAM_octet_string(OSSL_CIPHER_PARAM_IV, NULL, 0),
    OSSL_PARAM_octet_string(OSSL_CIPHER_PARAM_UPDATED_IV, NULL, 0),
    OSSL_PARAM_octet_string(OSSL_CIPHER_PARAM_AEAD_TAG, NULL, 0),
    OSSL_PARAM_size_t(OSSL_CIPHER_PARAM_AEAD_TLS1_AAD_PAD, NULL),
    OSSL_PARAM_int(OSSL_CIPHER_PARAM_FIPS_APPROVED_INDICATOR, NULL),
    OSSL_PARAM_END};

static const OSSL_PARAM awslc_prov_aead_settable_ctx[] = {
    OSSL_PARAM_size_t(OSSL_CIPHER_PARAM_AEAD_IVLEN, NULL),
    OSSL_PARAM_octet_string(OSSL_CIPHER_PARAM_AEAD_TAG, NULL, 0),
    OSSL_PARAM_octet_string(OSSL_CIPHER_PARAM_AEAD_TLS1_AAD, NULL, 0),
    OSSL_PARAM_octet_string(OSSL_CIPHER_PARAM_AEAD_TLS1_IV_FIXED, NULL, 0),
    OSSL_PARAM_END};

const OSSL_PARAM *awslc_prov_gcm_gettable_ctx_params(void *vctx,
                                                     void *provctx) {
  (void)vctx;
  (void)provctx;
  return awslc_prov_gcm_gettable_ctx;
}

const OSSL_PARAM *awslc_prov_gcm_settable_ctx_params(void *vctx,
                                                     void *provctx) {
  (void)vctx;
  (void)provctx;
  return awslc_prov_gcm_settable_ctx;
}

const OSSL_PARAM *awslc_prov_aead_gettable_ctx_params(void *vctx,
                                                      void *provctx) {
  (void)vctx;
  (void)provctx;
  return awslc_prov_aead_gettable_ctx;
}

const OSSL_PARAM *awslc_prov_aead_settable_ctx_params(void *vctx,
                                                      void *provctx) {
  (void)vctx;
  (void)provctx;
  return awslc_prov_aead_settable_ctx;
}

void *awslc_prov_aead_newctx(void *provctx, const AWSLC_PROV_CIPHER *cipher) {
  AWSLC_PROV_AEAD_CTX *ctx = NULL;
  AWSLC_PROV_CALL call;

  awslc_prov_call_begin(&call, provctx);
  ctx = awslc_prov_zalloc(sizeof(*ctx));
  if (ctx != NULL) {
    ctx->state = awslc_prov_be_aead_new(cipher->evp_cipher());
  }
  if (!AWSLC_PROV_CALL_END(&call, ctx != NULL && ctx->state != NULL,
                           cipher->name)) {
    awslc_prov_aead_freectx(ctx);
    return NULL;
  }
  ctx->provctx = (AWSLC_PROV_CTX *)provctx;
  ctx->cipher = cipher;
  ctx->fips_approved = awslc_prov_ctx_is_fips(ctx->provctx);
  return ctx;
}

void awslc_prov_aead_freectx(void *vctx) {
  AWSLC_PROV_AEAD_CTX *ctx = (AWSLC_PROV_AEAD_CTX *)vctx;

  if (ctx == NULL) {
    return;
  }
  awslc_prov_be_aead_free(ctx->state);
  awslc_prov_clear_free(ctx, sizeof(*ctx));
}

void *awslc_prov_aead_dupctx(void *vctx) {
  const AWSLC_PROV_AEAD_CTX *ctx = (const AWSLC_PROV_AEAD_CTX *)vctx;
  AWSLC_PROV_AEAD_CTX *copy = NULL;
  AWSLC_PROV_CALL call;

  if (ctx == NULL) {
    return NULL;
  }
  awslc_prov_call_begin(&call, ctx->provctx);
  copy = awslc_prov_zalloc(sizeof(*copy));
  if (copy != NULL) {
    *copy = *ctx;
    copy->state = awslc_prov_be_aead_dup(ctx->state);
  }
  if (!AWSLC_PROV_CALL_END(&call, copy != NULL && copy->state != NULL,
                           ctx->cipher->name)) {
    awslc_prov_aead_freectx(copy);
    return NULL;
  }
  return copy;
}

static int awslc_prov_aead_get_tag_param(const AWSLC_PROV_AEAD_CTX *ctx,
                                         OSSL_PARAM params[]) {
  OSSL_PARAM *p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_AEAD_TAG);
  AWSLC_PROV_CALL call;

  if (p == NULL) {
    return 1;
  }
  if (p->data_type != OSSL_PARAM_OCTET_STRING || ctx->vetoed) {
    AWSLC_PROV_ERROR_RAISE(ctx->provctx, AWSLC_PROV_R_INVALID_PARAMETER,
                           p->key);
    return 0;
  }
  if (p->data == NULL) {
    p->return_size = awslc_prov_be_aead_tag_length(ctx->state);
    return 1;
  }
  // The buffer's size is how much of the tag the caller wants.
  awslc_prov_call_begin(&call, ctx->provctx);
  if (!AWSLC_PROV_CALL_END(
          &call, awslc_prov_be_aead_get_tag(ctx->state, p->data, p->data_size),
          p->key)) {
    return 0;
  }
  p->return_size = p->data_size;
  return 1;
}

static int awslc_prov_aead_get_next_iv_param(const AWSLC_PROV_AEAD_CTX *ctx,
                                             OSSL_PARAM params[]) {
  OSSL_PARAM *p =
      OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_AEAD_TLS1_GET_IV_GEN);
  size_t len = 0;
  AWSLC_PROV_CALL call;

  if (p == NULL) {
    return 1;
  }
  if (p->data_type != OSSL_PARAM_OCTET_STRING || p->data == NULL) {
    AWSLC_PROV_ERROR_RAISE(ctx->provctx, AWSLC_PROV_R_INVALID_PARAMETER,
                           p->key);
    return 0;
  }
  // EVP_CTRL_GCM_IV_GEN sends its "all of the IV" length, -1, as size 0.
  len = p->data_size;
  if (len == 0 || len > awslc_prov_be_aead_iv_length(ctx->state)) {
    len = awslc_prov_be_aead_iv_length(ctx->state);
  }
  awslc_prov_call_begin(&call, ctx->provctx);
  if (!AWSLC_PROV_CALL_END(&call,
                           awslc_prov_be_aead_next_iv(ctx->state, p->data, len),
                           p->key)) {
    return 0;
  }
  p->return_size = len;
  return 1;
}

int awslc_prov_aead_get_ctx_params(void *vctx, OSSL_PARAM params[]) {
  AWSLC_PROV_AEAD_CTX *ctx = (AWSLC_PROV_AEAD_CTX *)vctx;
  const unsigned char *iv = NULL;
  size_t ivlen = 0;

  if (ctx == NULL || !awslc_prov_aead_get_next_iv_param(ctx, params)) {
    return 0;
  }
  iv = awslc_prov_be_aead_iv(ctx->state);
  ivlen = awslc_prov_be_aead_iv_length(ctx->state);
  return awslc_prov_param_set_size_t(
             ctx->provctx, params, OSSL_CIPHER_PARAM_KEYLEN,
             awslc_prov_be_cipher_key_length(ctx->cipher->evp_cipher())) &&
         awslc_prov_param_set_size_t(ctx->provctx, params,
                                     OSSL_CIPHER_PARAM_IVLEN, ivlen) &&
         awslc_prov_param_set_size_t(
             ctx->provctx, params, OSSL_CIPHER_PARAM_AEAD_TAGLEN,
             awslc_prov_be_aead_tag_length(ctx->state)) &&
         awslc_prov_cipher_set_iv_param(ctx->provctx, params,
                                        OSSL_CIPHER_PARAM_IV, iv, ivlen) &&
         awslc_prov_cipher_set_iv_param(
             ctx->provctx, params, OSSL_CIPHER_PARAM_UPDATED_IV, iv, ivlen) &&
         awslc_prov_aead_get_tag_param(ctx, params) &&
         awslc_prov_param_set_size_t(
             ctx->provctx, params, OSSL_CIPHER_PARAM_AEAD_TLS1_AAD_PAD,
             awslc_prov_be_aead_tls_aad_pad(ctx->state)) &&
         awslc_prov_param_set_uint(
             ctx->provctx, params, OSSL_CIPHER_PARAM_AEAD_IV_GENERATED,
             awslc_prov_be_aead_iv_generated(ctx->state)) &&
         awslc_prov_param_set_int(ctx->provctx, params,
                                  OSSL_CIPHER_PARAM_FIPS_APPROVED_INDICATOR,
                                  ctx->fips_approved);
}

// Hands |key|'s octets, if sent, to one backend setter. The size goes through
// as sent, because the whole-IV form of TLS1_IV_FIXED is SIZE_MAX.
static int awslc_prov_aead_apply(
    const AWSLC_PROV_AEAD_CTX *ctx, const OSSL_PARAM params[], const char *key,
    int (*set)(void *state, const unsigned char *in, size_t len)) {
  const OSSL_PARAM *p = OSSL_PARAM_locate_const(params, key);
  AWSLC_PROV_CALL call;

  if (p == NULL) {
    return 1;
  }
  if (p->data_type != OSSL_PARAM_OCTET_STRING) {
    AWSLC_PROV_ERROR_RAISE(ctx->provctx, AWSLC_PROV_R_INVALID_PARAMETER, key);
    return 0;
  }
  awslc_prov_call_begin(&call, ctx->provctx);
  return AWSLC_PROV_CALL_END(&call, set(ctx->state, p->data, p->data_size),
                             key);
}

static int awslc_prov_aead_apply_iv_length(const AWSLC_PROV_AEAD_CTX *ctx,
                                           const OSSL_PARAM params[]) {
  const OSSL_PARAM *p =
      OSSL_PARAM_locate_const(params, OSSL_CIPHER_PARAM_AEAD_IVLEN);
  size_t len = 0;
  AWSLC_PROV_CALL call;

  if (p == NULL) {
    return 1;
  }
  if (!OSSL_PARAM_get_size_t(p, &len)) {
    AWSLC_PROV_ERROR_RAISE(ctx->provctx, AWSLC_PROV_R_INVALID_PARAMETER,
                           p->key);
    return 0;
  }
  awslc_prov_call_begin(&call, ctx->provctx);
  return AWSLC_PROV_CALL_END(
      &call, awslc_prov_be_aead_set_iv_length(ctx->state, len), p->key);
}

// libssl also sends every TLS 1.2 record cipher tls-version and tls-mac-size,
// which an AEAD has no use for and must not refuse.
int awslc_prov_aead_set_ctx_params(void *vctx, const OSSL_PARAM params[]) {
  AWSLC_PROV_AEAD_CTX *ctx = (AWSLC_PROV_AEAD_CTX *)vctx;

  return ctx != NULL && awslc_prov_aead_apply_iv_length(ctx, params) &&
         awslc_prov_aead_apply(ctx, params, OSSL_CIPHER_PARAM_AEAD_TAG,
                               awslc_prov_be_aead_set_tag) &&
         awslc_prov_aead_apply(ctx, params,
                               OSSL_CIPHER_PARAM_AEAD_TLS1_IV_FIXED,
                               awslc_prov_be_aead_set_iv_fixed) &&
         awslc_prov_aead_apply(ctx, params,
                               OSSL_CIPHER_PARAM_AEAD_TLS1_SET_IV_INV,
                               awslc_prov_be_aead_set_iv_invocation) &&
         awslc_prov_aead_apply(ctx, params, OSSL_CIPHER_PARAM_AEAD_TLS1_AAD,
                               awslc_prov_be_aead_set_tls_aad);
}

// libcrypto splits key and IV across init calls and passes NULL for the one it
// is not setting.
static int awslc_prov_aead_init_op(AWSLC_PROV_AEAD_CTX *ctx,
                                   const unsigned char *key, size_t keylen,
                                   const unsigned char *iv, size_t ivlen,
                                   const OSSL_PARAM params[], int encrypt) {
  int starting = 0;
  AWSLC_PROV_CALL call;

  if (ctx == NULL) {
    return 0;
  }
  starting = key != NULL || iv != NULL ||
             encrypt != awslc_prov_be_aead_encrypting(ctx->state);
  // AWS-LC reads its own lengths from these pointers.
  if (key != NULL &&
      keylen != awslc_prov_be_cipher_key_length(ctx->cipher->evp_cipher())) {
    AWSLC_PROV_ERROR_RAISE(ctx->provctx, AWSLC_PROV_R_INVALID_PARAMETER,
                           OSSL_CIPHER_PARAM_KEYLEN);
    return 0;
  }
  if (iv != NULL && ivlen != awslc_prov_be_aead_iv_length(ctx->state)) {
    AWSLC_PROV_ERROR_RAISE(ctx->provctx, AWSLC_PROV_R_INVALID_PARAMETER,
                           OSSL_CIPHER_PARAM_IVLEN);
    return 0;
  }
  awslc_prov_call_begin(&call, ctx->provctx);
  if (!AWSLC_PROV_CALL_END(
          &call,
          awslc_prov_be_aead_init(ctx->state, key, keylen, iv, ivlen, encrypt),
          ctx->cipher->name)) {
    return 0;
  }
  // Any other init leaves the last message's tag readable, and so its verdict.
  if (starting) {
    ctx->fips_approved = awslc_prov_ctx_is_fips(ctx->provctx);
  }
  return awslc_prov_aead_set_ctx_params(ctx, params);
}

int awslc_prov_aead_encrypt_init(void *vctx, const unsigned char *key,
                                 size_t keylen, const unsigned char *iv,
                                 size_t ivlen, const OSSL_PARAM params[]) {
  return awslc_prov_aead_init_op((AWSLC_PROV_AEAD_CTX *)vctx, key, keylen, iv,
                                 ivlen, params, 1);
}

int awslc_prov_aead_decrypt_init(void *vctx, const unsigned char *key,
                                 size_t keylen, const unsigned char *iv,
                                 size_t ivlen, const OSSL_PARAM params[]) {
  return awslc_prov_aead_init_op((AWSLC_PROV_AEAD_CTX *)vctx, key, keylen, iv,
                                 ivlen, params, 0);
}

// Closes |call| around a backend call that |finished| a message or did not.
// The caller may publish what it produced only when this returns 1.
static int awslc_prov_aead_call_end(AWSLC_PROV_AEAD_CTX *ctx,
                                    AWSLC_PROV_CALL *call, int ok,
                                    int finished) {
  int published = 0;

  if (!ok || !finished || awslc_prov_be_aead_approved(ctx->state)) {
    published = AWSLC_PROV_CALL_END(call, ok, ctx->cipher->name);
  } else {
    published = AWSLC_PROV_CALL_END_UNAPPROVED(
        call, ok, ctx->cipher->name,
        awslc_prov_be_aead_encrypting(ctx->state)
            ? AWSLC_PROV_ENCRYPT_OPERATION_DESCRIPTION
            : AWSLC_PROV_DECRYPT_OPERATION_DESCRIPTION,
        &ctx->fips_approved);
  }
  if (ok && finished) {
    ctx->vetoed = !published;
  }
  return published;
}

int awslc_prov_aead_update_op(void *vctx, unsigned char *out, size_t *outl,
                              size_t outsize, const unsigned char *in,
                              size_t inl) {
  AWSLC_PROV_AEAD_CTX *ctx = (AWSLC_PROV_AEAD_CTX *)vctx;
  size_t produced = 0;
  int finished = 0;
  int ok = 0;
  AWSLC_PROV_CALL call;

  if (ctx == NULL) {
    return 0;
  }
  if (outl == NULL) {
    AWSLC_PROV_ERROR_RAISE(ctx->provctx, AWSLC_PROV_R_INVALID_PARAMETER,
                           ctx->cipher->name);
    return 0;
  }
  if (out != NULL && outsize < inl) {
    AWSLC_PROV_ERROR_RAISE(ctx->provctx, AWSLC_PROV_R_OUTPUT_BUFFER_TOO_SMALL,
                           ctx->cipher->name);
    return 0;
  }
  awslc_prov_call_begin(&call, ctx->provctx);
  ok =
      awslc_prov_be_aead_update(ctx->state, out, &produced, in, inl, &finished);
  if (!awslc_prov_aead_call_end(ctx, &call, ok, finished)) {
    // A refused call never touched |out|, which may still be the input.
    if (ok && out != NULL) {
      awslc_prov_cleanse(out, inl);
    }
    return 0;
  }
  *outl = produced;
  return 1;
}

int awslc_prov_aead_final_op(void *vctx, unsigned char *out, size_t *outl,
                             size_t outsize) {
  AWSLC_PROV_AEAD_CTX *ctx = (AWSLC_PROV_AEAD_CTX *)vctx;
  int finished = 0;
  int ok = 0;
  AWSLC_PROV_CALL call;

  (void)out;
  (void)outsize;
  if (ctx == NULL) {
    return 0;
  }
  if (outl == NULL) {
    AWSLC_PROV_ERROR_RAISE(ctx->provctx, AWSLC_PROV_R_INVALID_PARAMETER,
                           ctx->cipher->name);
    return 0;
  }
  awslc_prov_call_begin(&call, ctx->provctx);
  // An update that completed the message took the application's verdict on it.
  ok = awslc_prov_be_aead_final(ctx->state, &finished) &&
       (finished || !ctx->vetoed);
  if (!awslc_prov_aead_call_end(ctx, &call, ok, finished)) {
    return 0;
  }
  *outl = 0;
  return 1;
}

// EVP_Cipher. Whether no input finishes the message is each OpenSSL cipher's
// own rule: always for GCM, never for ChaCha20-Poly1305, and for CCM unless it
// is a text length, which has no output either.
int awslc_prov_aead_cipher_op(void *vctx, unsigned char *out, size_t *outl,
                              size_t outsize, const unsigned char *in,
                              size_t inl) {
  const AWSLC_PROV_AEAD_CTX *ctx = (const AWSLC_PROV_AEAD_CTX *)vctx;

  if (ctx == NULL) {
    return 0;
  }
  if (in == NULL && (ctx->cipher->mode == EVP_CIPH_GCM_MODE ||
                     (ctx->cipher->mode == EVP_CIPH_CCM_MODE && out != NULL))) {
    return awslc_prov_aead_final_op(vctx, out, outl, outsize);
  }
  return awslc_prov_aead_update_op(vctx, out, outl, outsize, in, inl);
}
