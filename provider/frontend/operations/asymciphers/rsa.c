// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

// Front side: RSA encryption's dispatch slots, PKCS#1 v1.5, OAEP, and raw, over
// keydata from the RSA key manager.

#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/params.h>
#include <openssl/rsa.h>

#include <limits.h>
#include <string.h>

#include "boundary.h"
#include "boundary/operations/rsa.h"
#include "boundary/utils.h"
#include "frontend/operations/rsa.h"
#include "frontend/provider.h"
#include "frontend/utils.h"

#define AWSLC_PROV_RSA_ASYM_CIPHER_NAME "RSA"

typedef struct {
  AWSLC_PROV_CTX *provctx;
  // An AWS-LC RSA, NULL until init.
  void *rsa;
  // Owns its |oaep_label|. AWS-LC sees these only when the operation runs, so
  // they may be set in any order.
  AWSLC_PROV_RSA_CRYPT_PARAMS settings;
} AWSLC_PROV_RSA_ASYM_CIPHER_CTX;

static const AWSLC_PROV_RSA_PAD_MODE awslc_prov_rsa_asym_cipher_paddings[] = {
    {RSA_PKCS1_PADDING, OSSL_PKEY_RSA_PAD_MODE_PKCSV15,
     AWSLC_PROV_RSA_PADDING_PKCS1},
    {RSA_NO_PADDING, OSSL_PKEY_RSA_PAD_MODE_NONE, AWSLC_PROV_RSA_PADDING_NONE},
    {RSA_PKCS1_OAEP_PADDING, OSSL_PKEY_RSA_PAD_MODE_OAEP,
     AWSLC_PROV_RSA_PADDING_OAEP},
    // A misspelling OpenSSL has always accepted.
    {RSA_PKCS1_OAEP_PADDING, "oeap", AWSLC_PROV_RSA_PADDING_OAEP},
    {RSA_PKCS1_WITH_TLS_PADDING, NULL, AWSLC_PROV_RSA_PADDING_TLS_PREMASTER},
};

// OSSL_ASYM_CIPHER_PARAM_IMPLICIT_REJECTION is left out on purpose. Callers
// that protect PKCS#1 v1.5 decryption with it look for it here, and take its
// presence to mean bad padding is not reported.
static const OSSL_PARAM awslc_prov_rsa_asym_cipher_settable[] = {
    OSSL_PARAM_utf8_string(OSSL_ASYM_CIPHER_PARAM_OAEP_DIGEST, NULL, 0),
    OSSL_PARAM_utf8_string(OSSL_ASYM_CIPHER_PARAM_OAEP_DIGEST_PROPS, NULL, 0),
    OSSL_PARAM_utf8_string(OSSL_ASYM_CIPHER_PARAM_PAD_MODE, NULL, 0),
    OSSL_PARAM_utf8_string(OSSL_ASYM_CIPHER_PARAM_MGF1_DIGEST, NULL, 0),
    OSSL_PARAM_utf8_string(OSSL_ASYM_CIPHER_PARAM_MGF1_DIGEST_PROPS, NULL, 0),
    OSSL_PARAM_octet_string(OSSL_ASYM_CIPHER_PARAM_OAEP_LABEL, NULL, 0),
    OSSL_PARAM_uint(OSSL_ASYM_CIPHER_PARAM_TLS_CLIENT_VERSION, NULL),
    OSSL_PARAM_uint(OSSL_ASYM_CIPHER_PARAM_TLS_NEGOTIATED_VERSION, NULL),
    OSSL_PARAM_END};

static const OSSL_PARAM awslc_prov_rsa_asym_cipher_gettable[] = {
    OSSL_PARAM_utf8_string(OSSL_ASYM_CIPHER_PARAM_OAEP_DIGEST, NULL, 0),
    OSSL_PARAM_utf8_string(OSSL_ASYM_CIPHER_PARAM_PAD_MODE, NULL, 0),
    OSSL_PARAM_utf8_string(OSSL_ASYM_CIPHER_PARAM_MGF1_DIGEST, NULL, 0),
    OSSL_PARAM_octet_ptr(OSSL_ASYM_CIPHER_PARAM_OAEP_LABEL, NULL, 0),
    OSSL_PARAM_uint(OSSL_ASYM_CIPHER_PARAM_TLS_CLIENT_VERSION, NULL),
    OSSL_PARAM_uint(OSSL_ASYM_CIPHER_PARAM_TLS_NEGOTIATED_VERSION, NULL),
    OSSL_PARAM_uint(OSSL_ASYM_CIPHER_PARAM_IMPLICIT_REJECTION, NULL),
    OSSL_PARAM_int(OSSL_ASYM_CIPHER_PARAM_FIPS_APPROVED_INDICATOR, NULL),
    OSSL_PARAM_END};

static OSSL_FUNC_asym_cipher_newctx_fn awslc_prov_rsa_asym_cipher_newctx;
static OSSL_FUNC_asym_cipher_freectx_fn awslc_prov_rsa_asym_cipher_freectx;
static OSSL_FUNC_asym_cipher_dupctx_fn awslc_prov_rsa_asym_cipher_dupctx;
static OSSL_FUNC_asym_cipher_encrypt_init_fn
    awslc_prov_rsa_asym_cipher_encrypt_init;
static OSSL_FUNC_asym_cipher_encrypt_fn awslc_prov_rsa_asym_cipher_encrypt;
static OSSL_FUNC_asym_cipher_decrypt_init_fn
    awslc_prov_rsa_asym_cipher_decrypt_init;
static OSSL_FUNC_asym_cipher_decrypt_fn awslc_prov_rsa_asym_cipher_decrypt;
static OSSL_FUNC_asym_cipher_get_ctx_params_fn
    awslc_prov_rsa_asym_cipher_get_ctx_params;
static OSSL_FUNC_asym_cipher_gettable_ctx_params_fn
    awslc_prov_rsa_asym_cipher_gettable_ctx_params;
static OSSL_FUNC_asym_cipher_set_ctx_params_fn
    awslc_prov_rsa_asym_cipher_set_ctx_params;
static OSSL_FUNC_asym_cipher_settable_ctx_params_fn
    awslc_prov_rsa_asym_cipher_settable_ctx_params;

static void awslc_prov_rsa_asym_cipher_free_label(
    AWSLC_PROV_RSA_CRYPT_PARAMS *settings) {
  awslc_prov_clear_free(settings->oaep_label, settings->oaep_label_len);
  settings->oaep_label = NULL;
  settings->oaep_label_len = 0;
}

// Points |settings| at a new copy of |label|, without freeing the label it had.
static int awslc_prov_rsa_asym_cipher_copy_label(
    const AWSLC_PROV_CTX *provctx, const void *label, size_t len,
    AWSLC_PROV_RSA_CRYPT_PARAMS *settings) {
  unsigned char *copy = NULL;
  AWSLC_PROV_CALL call;

  if (len > 0) {
    awslc_prov_call_begin(&call, provctx);
    copy = awslc_prov_zalloc(len);
    if (!AWSLC_PROV_CALL_END(&call, copy != NULL,
                             OSSL_ASYM_CIPHER_PARAM_OAEP_LABEL)) {
      return 0;
    }
    memcpy(copy, label, len);
  }
  settings->oaep_label = copy;
  settings->oaep_label_len = len;
  return 1;
}

static void *awslc_prov_rsa_asym_cipher_newctx(void *provctx) {
  AWSLC_PROV_RSA_ASYM_CIPHER_CTX *ctx = NULL;
  AWSLC_PROV_CALL call;

  awslc_prov_call_begin(&call, provctx);
  ctx = awslc_prov_zalloc(sizeof(*ctx));
  if (!AWSLC_PROV_CALL_END(&call, ctx != NULL,
                           AWSLC_PROV_RSA_ASYM_CIPHER_NAME)) {
    return NULL;
  }
  ctx->provctx = (AWSLC_PROV_CTX *)provctx;
  return ctx;
}

static void awslc_prov_rsa_asym_cipher_freectx(void *vctx) {
  AWSLC_PROV_RSA_ASYM_CIPHER_CTX *ctx = (AWSLC_PROV_RSA_ASYM_CIPHER_CTX *)vctx;

  if (ctx == NULL) {
    return;
  }
  awslc_prov_rsa_asym_cipher_free_label(&ctx->settings);
  awslc_prov_rsa_free(ctx->rsa);
  awslc_prov_clear_free(ctx, sizeof(*ctx));
}

static void *awslc_prov_rsa_asym_cipher_dupctx(void *vctx) {
  const AWSLC_PROV_RSA_ASYM_CIPHER_CTX *ctx =
      (const AWSLC_PROV_RSA_ASYM_CIPHER_CTX *)vctx;
  AWSLC_PROV_RSA_ASYM_CIPHER_CTX *copy = NULL;
  AWSLC_PROV_CALL call;

  if (ctx == NULL) {
    return NULL;
  }
  awslc_prov_call_begin(&call, ctx->provctx);
  copy = awslc_prov_zalloc(sizeof(*copy));
  const int ok =
      copy != NULL && (ctx->rsa == NULL || awslc_prov_rsa_up_ref(ctx->rsa));
  if (!AWSLC_PROV_CALL_END(&call, ok, AWSLC_PROV_RSA_ASYM_CIPHER_NAME)) {
    awslc_prov_clear_free(copy, sizeof(*copy));
    return NULL;
  }
  *copy = *ctx;
  copy->settings.oaep_label = NULL;
  copy->settings.oaep_label_len = 0;
  if (!awslc_prov_rsa_asym_cipher_copy_label(
          ctx->provctx, ctx->settings.oaep_label, ctx->settings.oaep_label_len,
          &copy->settings)) {
    awslc_prov_rsa_asym_cipher_freectx(copy);
    return NULL;
  }
  return copy;
}

static int awslc_prov_rsa_asym_cipher_get_uint(const AWSLC_PROV_CTX *provctx,
                                               const OSSL_PARAM params[],
                                               const char *key,
                                               unsigned int max,
                                               unsigned int *out) {
  const OSSL_PARAM *p = OSSL_PARAM_locate_const(params, key);
  unsigned int value = 0;

  if (p == NULL) {
    return 1;
  }
  if (!OSSL_PARAM_get_uint(p, &value) || value > max) {
    AWSLC_PROV_ERROR_RAISE(provctx, AWSLC_PROV_R_INVALID_PARAMETER, key);
    return 0;
  }
  *out = value;
  return 1;
}

// Reads |params| over |settings|. A label in |params| arrives as a new copy,
// and the one |settings| had is still the caller's to free. On failure the
// caller frees nothing.
static int awslc_prov_rsa_asym_cipher_read_params(
    const AWSLC_PROV_CTX *provctx, const OSSL_PARAM params[],
    AWSLC_PROV_RSA_CRYPT_PARAMS *settings) {
  const OSSL_PARAM *p = NULL;
  unsigned int implicit_rejection = 0;

  p = OSSL_PARAM_locate_const(params, OSSL_ASYM_CIPHER_PARAM_PAD_MODE);
  if (p != NULL && !awslc_prov_rsa_param_get_padding(
                       p, awslc_prov_rsa_asym_cipher_paddings,
                       AWSLC_PROV_COUNT(awslc_prov_rsa_asym_cipher_paddings),
                       &settings->padding)) {
    AWSLC_PROV_ERROR_RAISE(provctx, AWSLC_PROV_R_INVALID_PARAMETER, p->key);
    return 0;
  }
  // The digests' property params are accepted and ignored: the digests are
  // AWS-LC's own, so there is nothing to fetch.
  if (!awslc_prov_param_get_digest(
          provctx,
          OSSL_PARAM_locate_const(params, OSSL_ASYM_CIPHER_PARAM_OAEP_DIGEST),
          &settings->oaep_digest) ||
      !awslc_prov_param_get_digest(
          provctx,
          OSSL_PARAM_locate_const(params, OSSL_ASYM_CIPHER_PARAM_MGF1_DIGEST),
          &settings->mgf1_digest)) {
    return 0;
  }
  if (settings->padding == AWSLC_PROV_RSA_PADDING_OAEP &&
      settings->oaep_digest == NULL) {
    settings->oaep_digest = AWSLC_PROV_RSA_OAEP_DEFAULT_DIGEST;
  }
  // AWS-LC reports a PKCS#1 v1.5 padding failure, so implicit rejection can be
  // turned off but not on.
  if (!awslc_prov_rsa_asym_cipher_get_uint(
          provctx, params, OSSL_ASYM_CIPHER_PARAM_TLS_CLIENT_VERSION, UINT_MAX,
          &settings->tls_client_version) ||
      !awslc_prov_rsa_asym_cipher_get_uint(
          provctx, params, OSSL_ASYM_CIPHER_PARAM_TLS_NEGOTIATED_VERSION,
          UINT_MAX, &settings->tls_negotiated_version) ||
      !awslc_prov_rsa_asym_cipher_get_uint(
          provctx, params, OSSL_ASYM_CIPHER_PARAM_IMPLICIT_REJECTION, 0,
          &implicit_rejection)) {
    return 0;
  }
  p = OSSL_PARAM_locate_const(params, OSSL_ASYM_CIPHER_PARAM_OAEP_LABEL);
  if (p == NULL) {
    return 1;
  }
  // OpenSSL passes on a NULL label with whatever length the caller gave it, and
  // its OSSL_PARAM_get_octet_string_ptr crashes on an OSSL_PARAM_OCTET_PTR with
  // NULL data.
  if (p->data_type != OSSL_PARAM_OCTET_STRING ||
      (p->data == NULL && p->data_size > 0)) {
    AWSLC_PROV_ERROR_RAISE(provctx, AWSLC_PROV_R_INVALID_PARAMETER, p->key);
    return 0;
  }
  return awslc_prov_rsa_asym_cipher_copy_label(provctx, p->data, p->data_size,
                                               settings);
}

static int awslc_prov_rsa_asym_cipher_set_ctx_params(
    void *vctx, const OSSL_PARAM params[]) {
  AWSLC_PROV_RSA_ASYM_CIPHER_CTX *ctx = (AWSLC_PROV_RSA_ASYM_CIPHER_CTX *)vctx;
  AWSLC_PROV_RSA_CRYPT_PARAMS staged;

  if (ctx == NULL) {
    return 0;
  }
  staged = ctx->settings;
  if (!awslc_prov_rsa_asym_cipher_read_params(ctx->provctx, params, &staged)) {
    return 0;
  }
  if (staged.oaep_label != ctx->settings.oaep_label) {
    awslc_prov_rsa_asym_cipher_free_label(&ctx->settings);
  }
  ctx->settings = staged;
  return 1;
}

static const OSSL_PARAM *awslc_prov_rsa_asym_cipher_settable_ctx_params(
    void *vctx, void *provctx) {
  (void)vctx;
  (void)provctx;
  return awslc_prov_rsa_asym_cipher_settable;
}

static int awslc_prov_rsa_asym_cipher_get_ctx_params(void *vctx,
                                                     OSSL_PARAM params[]) {
  const AWSLC_PROV_RSA_ASYM_CIPHER_CTX *ctx =
      (const AWSLC_PROV_RSA_ASYM_CIPHER_CTX *)vctx;
  const AWSLC_PROV_RSA_CRYPT_PARAMS *settings = NULL;
  const char *oaep_digest = NULL;
  OSSL_PARAM *p = NULL;

  if (ctx == NULL) {
    return 0;
  }
  settings = &ctx->settings;
  oaep_digest = settings->oaep_digest == NULL ? "" : settings->oaep_digest;
  p = OSSL_PARAM_locate(params, OSSL_ASYM_CIPHER_PARAM_PAD_MODE);
  if (p != NULL && !awslc_prov_rsa_param_set_padding(
                       ctx->provctx, p, awslc_prov_rsa_asym_cipher_paddings,
                       AWSLC_PROV_COUNT(awslc_prov_rsa_asym_cipher_paddings),
                       (int)settings->padding)) {
    return 0;
  }
  p = OSSL_PARAM_locate(params, OSSL_ASYM_CIPHER_PARAM_OAEP_LABEL);
  if (p != NULL && !OSSL_PARAM_set_octet_ptr(p, settings->oaep_label,
                                             settings->oaep_label_len)) {
    AWSLC_PROV_ERROR_RAISE(ctx->provctx, AWSLC_PROV_R_INVALID_PARAMETER,
                           p->key);
    return 0;
  }
  return awslc_prov_param_set_utf8_string(ctx->provctx, params,
                                          OSSL_ASYM_CIPHER_PARAM_OAEP_DIGEST,
                                          oaep_digest) &&
         awslc_prov_param_set_utf8_string(
             ctx->provctx, params, OSSL_ASYM_CIPHER_PARAM_MGF1_DIGEST,
             settings->mgf1_digest == NULL ? oaep_digest
                                           : settings->mgf1_digest) &&
         awslc_prov_param_set_uint(ctx->provctx, params,
                                   OSSL_ASYM_CIPHER_PARAM_TLS_CLIENT_VERSION,
                                   settings->tls_client_version) &&
         awslc_prov_param_set_uint(
             ctx->provctx, params,
             OSSL_ASYM_CIPHER_PARAM_TLS_NEGOTIATED_VERSION,
             settings->tls_negotiated_version) &&
         awslc_prov_param_set_uint(ctx->provctx, params,
                                   OSSL_ASYM_CIPHER_PARAM_IMPLICIT_REJECTION,
                                   0) &&
         // No RSA encryption is approved.
         awslc_prov_param_set_int(
             ctx->provctx, params,
             OSSL_ASYM_CIPHER_PARAM_FIPS_APPROVED_INDICATOR, 0);
}

static const OSSL_PARAM *awslc_prov_rsa_asym_cipher_gettable_ctx_params(
    void *vctx, void *provctx) {
  (void)vctx;
  (void)provctx;
  return awslc_prov_rsa_asym_cipher_gettable;
}

// On failure the context keeps its previous key and settings.
static int awslc_prov_rsa_asym_cipher_init(AWSLC_PROV_RSA_ASYM_CIPHER_CTX *ctx,
                                           const AWSLC_PROV_RSA_KEY *key,
                                           int encrypting,
                                           const OSSL_PARAM params[]) {
  AWSLC_PROV_RSA_CRYPT_PARAMS settings = {.padding =
                                              AWSLC_PROV_RSA_PADDING_PKCS1};
  AWSLC_PROV_CALL call;

  if (ctx == NULL) {
    return 0;
  }
  if (key == NULL || key->rsa == NULL) {
    AWSLC_PROV_ERROR_RAISE(ctx->provctx, AWSLC_PROV_R_INVALID_PARAMETER,
                           AWSLC_PROV_RSA_ASYM_CIPHER_NAME);
    return 0;
  }
  if (!awslc_prov_rsa_asym_cipher_read_params(ctx->provctx, params,
                                              &settings)) {
    return 0;
  }
  awslc_prov_call_begin(&call, ctx->provctx);
  const int ok =
      awslc_prov_be_rsa_crypt_supported(key->rsa, key->pss, encrypting) &&
      awslc_prov_rsa_up_ref(key->rsa);
  if (!AWSLC_PROV_CALL_END(&call, ok, AWSLC_PROV_RSA_ASYM_CIPHER_NAME)) {
    awslc_prov_rsa_asym_cipher_free_label(&settings);
    return 0;
  }
  awslc_prov_rsa_free(ctx->rsa);
  ctx->rsa = key->rsa;
  awslc_prov_rsa_asym_cipher_free_label(&ctx->settings);
  ctx->settings = settings;
  return 1;
}

static int awslc_prov_rsa_asym_cipher_encrypt_init(void *vctx, void *provkey,
                                                   const OSSL_PARAM params[]) {
  return awslc_prov_rsa_asym_cipher_init((AWSLC_PROV_RSA_ASYM_CIPHER_CTX *)vctx,
                                         (const AWSLC_PROV_RSA_KEY *)provkey, 1,
                                         params);
}

static int awslc_prov_rsa_asym_cipher_decrypt_init(void *vctx, void *provkey,
                                                   const OSSL_PARAM params[]) {
  return awslc_prov_rsa_asym_cipher_init((AWSLC_PROV_RSA_ASYM_CIPHER_CTX *)vctx,
                                         (const AWSLC_PROV_RSA_KEY *)provkey, 0,
                                         params);
}

// Closes |call| around an encryption or decryption into |out|, wiping whatever
// it wrote unless the result may be published. A NULL |out| was a size probe.
//
// RSA encryption is outside AWS-LC's FIPS module, but the randomness and
// digests its padding draws on are not, and they move the service indicator.
// Asking AWS-LC would report an unapproved operation approved.
static int awslc_prov_rsa_asym_cipher_end(AWSLC_PROV_CALL *call, int ok,
                                          const char *description,
                                          unsigned char *out, size_t outsize) {
  int approved = 1;

  if (out == NULL) {
    return AWSLC_PROV_CALL_END(call, ok, AWSLC_PROV_RSA_ASYM_CIPHER_NAME);
  }
  ok = AWSLC_PROV_CALL_END_UNAPPROVED(call, ok, AWSLC_PROV_RSA_ASYM_CIPHER_NAME,
                                      description, &approved);
  if (!ok) {
    awslc_prov_cleanse(out, outsize);
  }
  return ok;
}

static int awslc_prov_rsa_asym_cipher_ready(
    const AWSLC_PROV_RSA_ASYM_CIPHER_CTX *ctx) {
  if (ctx == NULL) {
    return 0;
  }
  if (ctx->rsa == NULL) {
    AWSLC_PROV_ERROR_RAISE(ctx->provctx, AWSLC_PROV_R_INVALID_PARAMETER,
                           AWSLC_PROV_RSA_ASYM_CIPHER_NAME);
    return 0;
  }
  return 1;
}

static int awslc_prov_rsa_asym_cipher_encrypt(void *vctx, unsigned char *out,
                                              size_t *outlen, size_t outsize,
                                              const unsigned char *in,
                                              size_t inlen) {
  const AWSLC_PROV_RSA_ASYM_CIPHER_CTX *ctx =
      (const AWSLC_PROV_RSA_ASYM_CIPHER_CTX *)vctx;
  AWSLC_PROV_CALL call;

  if (!awslc_prov_rsa_asym_cipher_ready(ctx)) {
    return 0;
  }
  awslc_prov_call_begin(&call, ctx->provctx);
  const int ok = awslc_prov_be_rsa_encrypt(ctx->rsa, &ctx->settings, out,
                                           outlen, outsize, in, inlen);
  return awslc_prov_rsa_asym_cipher_end(
      &call, ok, AWSLC_PROV_ENCRYPT_OPERATION_DESCRIPTION, out, outsize);
}

static int awslc_prov_rsa_asym_cipher_decrypt(void *vctx, unsigned char *out,
                                              size_t *outlen, size_t outsize,
                                              const unsigned char *in,
                                              size_t inlen) {
  const AWSLC_PROV_RSA_ASYM_CIPHER_CTX *ctx =
      (const AWSLC_PROV_RSA_ASYM_CIPHER_CTX *)vctx;
  AWSLC_PROV_CALL call;

  if (!awslc_prov_rsa_asym_cipher_ready(ctx)) {
    return 0;
  }
  if (out != NULL &&
      ctx->settings.padding == AWSLC_PROV_RSA_PADDING_TLS_PREMASTER) {
    // AWS-LC has no TLS premaster mode, so these checks are the provider's.
    if (ctx->settings.tls_client_version == 0) {
      AWSLC_PROV_ERROR_RAISE(ctx->provctx, AWSLC_PROV_R_INVALID_PARAMETER,
                             OSSL_ASYM_CIPHER_PARAM_TLS_CLIENT_VERSION);
      return 0;
    }
    if (outsize < AWSLC_PROV_TLS_PREMASTER_SIZE) {
      AWSLC_PROV_ERROR_RAISE(ctx->provctx, AWSLC_PROV_R_OUTPUT_BUFFER_TOO_SMALL,
                             AWSLC_PROV_RSA_ASYM_CIPHER_NAME);
      return 0;
    }
  }
  awslc_prov_call_begin(&call, ctx->provctx);
  const int ok = awslc_prov_be_rsa_decrypt(ctx->rsa, &ctx->settings, out,
                                           outlen, outsize, in, inlen);
  return awslc_prov_rsa_asym_cipher_end(
      &call, ok, AWSLC_PROV_DECRYPT_OPERATION_DESCRIPTION, out, outsize);
}

const OSSL_DISPATCH awslc_prov_rsa_asym_cipher_functions[] = {
    {OSSL_FUNC_ASYM_CIPHER_NEWCTX,
     (void (*)(void))awslc_prov_rsa_asym_cipher_newctx},
    {OSSL_FUNC_ASYM_CIPHER_ENCRYPT_INIT,
     (void (*)(void))awslc_prov_rsa_asym_cipher_encrypt_init},
    {OSSL_FUNC_ASYM_CIPHER_ENCRYPT,
     (void (*)(void))awslc_prov_rsa_asym_cipher_encrypt},
    {OSSL_FUNC_ASYM_CIPHER_DECRYPT_INIT,
     (void (*)(void))awslc_prov_rsa_asym_cipher_decrypt_init},
    {OSSL_FUNC_ASYM_CIPHER_DECRYPT,
     (void (*)(void))awslc_prov_rsa_asym_cipher_decrypt},
    {OSSL_FUNC_ASYM_CIPHER_FREECTX,
     (void (*)(void))awslc_prov_rsa_asym_cipher_freectx},
    {OSSL_FUNC_ASYM_CIPHER_DUPCTX,
     (void (*)(void))awslc_prov_rsa_asym_cipher_dupctx},
    {OSSL_FUNC_ASYM_CIPHER_GET_CTX_PARAMS,
     (void (*)(void))awslc_prov_rsa_asym_cipher_get_ctx_params},
    {OSSL_FUNC_ASYM_CIPHER_GETTABLE_CTX_PARAMS,
     (void (*)(void))awslc_prov_rsa_asym_cipher_gettable_ctx_params},
    {OSSL_FUNC_ASYM_CIPHER_SET_CTX_PARAMS,
     (void (*)(void))awslc_prov_rsa_asym_cipher_set_ctx_params},
    {OSSL_FUNC_ASYM_CIPHER_SETTABLE_CTX_PARAMS,
     (void (*)(void))awslc_prov_rsa_asym_cipher_settable_ctx_params},
    OSSL_DISPATCH_END};
