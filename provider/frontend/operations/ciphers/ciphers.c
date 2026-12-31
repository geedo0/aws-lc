// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

// Front side: the generic cipher slots, over any algorithm whose row names a
// non-custom AWS-LC EVP_CIPHER.

#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <openssl/prov_ssl.h>

#include "boundary.h"
#include "boundary/ciphers.h"
#include "frontend/operations/ciphers/ciphers.h"
#include "frontend/param_names.h"
#include "frontend/provider.h"
#include "frontend/utils.h"

typedef struct {
  AWSLC_PROV_CTX *provctx;
  const AWSLC_PROV_CIPHER *cipher;
  // AWS-LC's EVP_CIPHER_CTX
  void *state;
  // Set by the first init with a key
  int key_set;
  // The version of the TLS records updates handle, or 0 to stream.
  unsigned int tls_version;
  // The length of the MAC to take off each decrypted record, or 0 when libssl
  // has checked it already, and the last one taken, which libssl reads in
  // place.
  size_t tls_mac_size;
  unsigned char tls_mac[EVP_MAX_MD_SIZE];
  int fips_approved;
} AWSLC_PROV_CIPHER_CTX;

static const OSSL_PARAM awslc_prov_cipher_gettable[] = {
    OSSL_PARAM_uint(OSSL_CIPHER_PARAM_MODE, NULL),
    OSSL_PARAM_size_t(OSSL_CIPHER_PARAM_KEYLEN, NULL),
    OSSL_PARAM_size_t(OSSL_CIPHER_PARAM_IVLEN, NULL),
    OSSL_PARAM_size_t(OSSL_CIPHER_PARAM_BLOCK_SIZE, NULL),
    OSSL_PARAM_int(OSSL_CIPHER_PARAM_AEAD, NULL),
    OSSL_PARAM_int(OSSL_CIPHER_PARAM_CUSTOM_IV, NULL),
    OSSL_PARAM_int(OSSL_CIPHER_PARAM_CTS, NULL),
    OSSL_PARAM_int(OSSL_CIPHER_PARAM_TLS1_MULTIBLOCK, NULL),
    OSSL_PARAM_int(OSSL_CIPHER_PARAM_HAS_RAND_KEY, NULL),
    OSSL_PARAM_int(OSSL_CIPHER_PARAM_ENCRYPT_THEN_MAC, NULL),
    OSSL_PARAM_END};

static const OSSL_PARAM awslc_prov_cipher_gettable_ctx[] = {
    OSSL_PARAM_size_t(OSSL_CIPHER_PARAM_KEYLEN, NULL),
    OSSL_PARAM_size_t(OSSL_CIPHER_PARAM_IVLEN, NULL),
    OSSL_PARAM_uint(OSSL_CIPHER_PARAM_PADDING, NULL),
    OSSL_PARAM_octet_string(OSSL_CIPHER_PARAM_IV, NULL, 0),
    OSSL_PARAM_octet_string(OSSL_CIPHER_PARAM_UPDATED_IV, NULL, 0),
    OSSL_PARAM_uint(OSSL_CIPHER_PARAM_NUM, NULL),
    OSSL_PARAM_octet_ptr(OSSL_CIPHER_PARAM_TLS_MAC, NULL, 0),
    OSSL_PARAM_int(OSSL_CIPHER_PARAM_FIPS_APPROVED_INDICATOR, NULL),
    OSSL_PARAM_END};

static const OSSL_PARAM awslc_prov_cipher_settable_ctx[] = {
    OSSL_PARAM_size_t(OSSL_CIPHER_PARAM_KEYLEN, NULL),
    OSSL_PARAM_uint(OSSL_CIPHER_PARAM_PADDING, NULL),
    // Refused by every mode but CBC.
    OSSL_PARAM_uint(OSSL_CIPHER_PARAM_TLS_VERSION, NULL),
    OSSL_PARAM_size_t(OSSL_CIPHER_PARAM_TLS_MAC_SIZE, NULL), OSSL_PARAM_END};

void *awslc_prov_cipher_newctx(void *provctx, const AWSLC_PROV_CIPHER *cipher) {
  AWSLC_PROV_CIPHER_CTX *ctx = NULL;
  AWSLC_PROV_CALL call;

  awslc_prov_call_begin(&call, provctx);
  ctx = awslc_prov_zalloc(sizeof(*ctx));
  if (ctx != NULL) {
    ctx->state = awslc_prov_be_cipher_new(cipher->evp_cipher());
  }
  if (!AWSLC_PROV_CALL_END(&call, ctx != NULL && ctx->state != NULL,
                           cipher->name)) {
    awslc_prov_cipher_freectx(ctx);
    return NULL;
  }
  ctx->provctx = (AWSLC_PROV_CTX *)provctx;
  ctx->cipher = cipher;
  ctx->fips_approved = awslc_prov_ctx_is_fips(ctx->provctx);
  return ctx;
}

void awslc_prov_cipher_freectx(void *vctx) {
  AWSLC_PROV_CIPHER_CTX *ctx = (AWSLC_PROV_CIPHER_CTX *)vctx;

  if (ctx == NULL) {
    return;
  }
  awslc_prov_be_cipher_free(ctx->state);
  awslc_prov_clear_free(ctx, sizeof(*ctx));
}

void *awslc_prov_cipher_dupctx(void *vctx) {
  const AWSLC_PROV_CIPHER_CTX *ctx = (const AWSLC_PROV_CIPHER_CTX *)vctx;
  AWSLC_PROV_CIPHER_CTX *copy = NULL;
  AWSLC_PROV_CALL call;

  if (ctx == NULL) {
    return NULL;
  }
  awslc_prov_call_begin(&call, ctx->provctx);
  copy = awslc_prov_zalloc(sizeof(*copy));
  if (copy != NULL) {
    *copy = *ctx;
    copy->state = awslc_prov_be_cipher_dup(ctx->state);
  }
  if (!AWSLC_PROV_CALL_END(&call, copy != NULL && copy->state != NULL,
                           ctx->cipher->name)) {
    awslc_prov_cipher_freectx(copy);
    return NULL;
  }
  return copy;
}

int awslc_prov_cipher_get_params(OSSL_PARAM params[],
                                 const AWSLC_PROV_CIPHER *cipher) {
  const void *evp_cipher = cipher->evp_cipher();

  return awslc_prov_cipher_report_params(
      params, cipher->mode, awslc_prov_be_cipher_key_length(evp_cipher),
      cipher->iv_len != 0 ? cipher->iv_len
                          : awslc_prov_be_cipher_iv_length(evp_cipher),
      awslc_prov_be_cipher_block_size(evp_cipher),
      cipher->custom_iv || cipher->aead, cipher->aead);
}

int awslc_prov_cipher_report_params(OSSL_PARAM params[], unsigned int mode,
                                    size_t key_len, size_t iv_len,
                                    size_t block_size, int custom_iv,
                                    int aead) {
  return awslc_prov_param_set_uint(NULL, params, OSSL_CIPHER_PARAM_MODE,
                                   mode) &&
         awslc_prov_param_set_size_t(NULL, params, OSSL_CIPHER_PARAM_KEYLEN,
                                     key_len) &&
         awslc_prov_param_set_size_t(NULL, params, OSSL_CIPHER_PARAM_IVLEN,
                                     iv_len) &&
         awslc_prov_param_set_size_t(NULL, params, OSSL_CIPHER_PARAM_BLOCK_SIZE,
                                     block_size) &&
         awslc_prov_param_set_int(NULL, params, OSSL_CIPHER_PARAM_AEAD, aead) &&
         awslc_prov_param_set_int(NULL, params, OSSL_CIPHER_PARAM_CUSTOM_IV,
                                  custom_iv) &&
         awslc_prov_param_set_int(NULL, params, OSSL_CIPHER_PARAM_CTS, 0) &&
         awslc_prov_param_set_int(NULL, params,
                                  OSSL_CIPHER_PARAM_TLS1_MULTIBLOCK, 0) &&
         awslc_prov_param_set_int(NULL, params, OSSL_CIPHER_PARAM_HAS_RAND_KEY,
                                  0) &&
         awslc_prov_param_set_int(NULL, params,
                                  OSSL_CIPHER_PARAM_ENCRYPT_THEN_MAC, 0);
}

const OSSL_PARAM *awslc_prov_cipher_gettable_params(void *provctx) {
  (void)provctx;
  return awslc_prov_cipher_gettable;
}

int awslc_prov_cipher_set_iv_param(const AWSLC_PROV_CTX *provctx,
                                   OSSL_PARAM params[], const char *key,
                                   const unsigned char *iv, size_t iv_len) {
  OSSL_PARAM *p = OSSL_PARAM_locate(params, key);

  if (p == NULL) {
    return 1;
  }
  if (iv == NULL) {
    AWSLC_PROV_ERROR_RAISE(provctx, AWSLC_PROV_R_INVALID_PARAMETER, key);
    return 0;
  }
  // Dispatching on the type, rather than trying each setter, keeps the failed
  // setter's error off the caller's queue.
  if (p->data_type == OSSL_PARAM_OCTET_PTR) {
    return OSSL_PARAM_set_octet_ptr(p, iv, iv_len);
  }
  return awslc_prov_param_set_octet_string(provctx, params, key, iv, iv_len);
}

int awslc_prov_cipher_get_ctx_params(void *vctx, OSSL_PARAM params[]) {
  AWSLC_PROV_CIPHER_CTX *ctx = (AWSLC_PROV_CIPHER_CTX *)vctx;
  const void *evp_cipher = NULL;
  size_t iv_len = 0;
  OSSL_PARAM *tls_mac = NULL;

  if (ctx == NULL) {
    return 0;
  }
  tls_mac = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_TLS_MAC);
  if (tls_mac != NULL &&
      !OSSL_PARAM_set_octet_ptr(tls_mac, ctx->tls_mac, ctx->tls_mac_size)) {
    return 0;
  }
  evp_cipher = ctx->cipher->evp_cipher();
  iv_len = awslc_prov_be_cipher_iv_length(evp_cipher);
  return awslc_prov_param_set_size_t(
             ctx->provctx, params, OSSL_CIPHER_PARAM_KEYLEN,
             awslc_prov_be_cipher_key_length(evp_cipher)) &&
         awslc_prov_param_set_size_t(ctx->provctx, params,
                                     OSSL_CIPHER_PARAM_IVLEN, iv_len) &&
         awslc_prov_param_set_uint(ctx->provctx, params,
                                   OSSL_CIPHER_PARAM_PADDING,
                                   awslc_prov_be_cipher_padding(ctx->state)) &&
         awslc_prov_cipher_set_iv_param(
             ctx->provctx, params, OSSL_CIPHER_PARAM_IV,
             awslc_prov_be_cipher_iv(ctx->state, 0), iv_len) &&
         awslc_prov_cipher_set_iv_param(
             ctx->provctx, params, OSSL_CIPHER_PARAM_UPDATED_IV,
             awslc_prov_be_cipher_iv(ctx->state, 1), iv_len) &&
         awslc_prov_param_set_uint(ctx->provctx, params, OSSL_CIPHER_PARAM_NUM,
                                   awslc_prov_be_cipher_num(ctx->state)) &&
         awslc_prov_param_set_int(ctx->provctx, params,
                                  OSSL_CIPHER_PARAM_FIPS_APPROVED_INDICATOR,
                                  ctx->fips_approved);
}

const OSSL_PARAM *awslc_prov_cipher_gettable_ctx_params(void *vctx,
                                                        void *provctx) {
  (void)vctx;
  (void)provctx;
  return awslc_prov_cipher_gettable_ctx;
}

// num sets the position within a CTR keystream block, which AWS-LC does not let
// a caller do. Dropping it would change the result silently.
static int awslc_prov_cipher_refuse_num(const AWSLC_PROV_CIPHER_CTX *ctx,
                                        const OSSL_PARAM params[]) {
  if (OSSL_PARAM_locate_const(params, OSSL_CIPHER_PARAM_NUM) != NULL) {
    AWSLC_PROV_ERROR_RAISE(ctx->provctx, AWSLC_PROV_R_INVALID_PARAMETER,
                           OSSL_CIPHER_PARAM_NUM);
    return 0;
  }
  return 1;
}

// The versions with CBC records and TLS padding. SSL 3.0 pads differently.
static int awslc_prov_cipher_is_tls_version(unsigned int version) {
  switch (version) {
    case TLS1_VERSION:
    case TLS1_1_VERSION:
    case TLS1_2_VERSION:
    case DTLS1_BAD_VER:
    case DTLS1_VERSION:
    case DTLS1_2_VERSION:
      return 1;
    default:
      return 0;
  }
}

// libssl sets both params on every CBC record cipher. The MAC size is zero with
// encrypt-then-MAC, and otherwise asks for a MAC to be taken off each decrypted
// record.
static int awslc_prov_cipher_set_tls_params(AWSLC_PROV_CIPHER_CTX *ctx,
                                            const OSSL_PARAM params[]) {
  const int is_cbc = ctx->cipher->mode == EVP_CIPH_CBC_MODE;
  const OSSL_PARAM *p = NULL;
  unsigned int version = 0;
  size_t mac_size = 0;

  p = OSSL_PARAM_locate_const(params, OSSL_CIPHER_PARAM_TLS_MAC_SIZE);
  if (p != NULL && (!is_cbc || !OSSL_PARAM_get_size_t(p, &mac_size) ||
                    mac_size > sizeof(ctx->tls_mac))) {
    AWSLC_PROV_ERROR_RAISE(ctx->provctx, AWSLC_PROV_R_INVALID_PARAMETER,
                           p->key);
    return 0;
  }
  if (p != NULL) {
    ctx->tls_mac_size = mac_size;
  }
  p = OSSL_PARAM_locate_const(params, OSSL_CIPHER_PARAM_TLS_VERSION);
  if (p == NULL) {
    return 1;
  }
  if (!is_cbc || !OSSL_PARAM_get_uint(p, &version) ||
      !awslc_prov_cipher_is_tls_version(version)) {
    AWSLC_PROV_ERROR_RAISE(ctx->provctx, AWSLC_PROV_R_INVALID_PARAMETER,
                           p->key);
    return 0;
  }
  ctx->tls_version = version;
  return 1;
}

int awslc_prov_cipher_check_keylen(const AWSLC_PROV_CTX *provctx,
                                   const OSSL_PARAM params[], size_t key_len) {
  const OSSL_PARAM *p =
      OSSL_PARAM_locate_const(params, OSSL_CIPHER_PARAM_KEYLEN);
  size_t keylen = 0;

  if (p == NULL || (OSSL_PARAM_get_size_t(p, &keylen) && keylen == key_len)) {
    return 1;
  }
  AWSLC_PROV_ERROR_RAISE(provctx, AWSLC_PROV_R_INVALID_PARAMETER, p->key);
  return 0;
}

static int awslc_prov_cipher_get_padding(const AWSLC_PROV_CIPHER_CTX *ctx,
                                         const OSSL_PARAM params[],
                                         const OSSL_PARAM **p, int *padding) {
  unsigned int value = 0;

  *p = OSSL_PARAM_locate_const(params, OSSL_CIPHER_PARAM_PADDING);
  if (*p == NULL) {
    return 1;
  }
  if (!OSSL_PARAM_get_uint(*p, &value)) {
    AWSLC_PROV_ERROR_RAISE(ctx->provctx, AWSLC_PROV_R_INVALID_PARAMETER,
                           (*p)->key);
    return 0;
  }
  *padding = value != 0;
  return 1;
}

int awslc_prov_cipher_set_ctx_params(void *vctx, const OSSL_PARAM params[]) {
  AWSLC_PROV_CIPHER_CTX *ctx = (AWSLC_PROV_CIPHER_CTX *)vctx;
  const OSSL_PARAM *pad_param = NULL;
  int padding = 0;
  AWSLC_PROV_CALL call;

  if (ctx == NULL) {
    return 0;
  }
  if (!awslc_prov_cipher_refuse_num(ctx, params) ||
      !awslc_prov_cipher_check_keylen(
          ctx->provctx, params,
          awslc_prov_be_cipher_key_length(ctx->cipher->evp_cipher())) ||
      !awslc_prov_cipher_get_padding(ctx, params, &pad_param, &padding) ||
      !awslc_prov_cipher_set_tls_params(ctx, params)) {
    return 0;
  }
  if (pad_param == NULL) {
    return 1;
  }
  awslc_prov_call_begin(&call, ctx->provctx);
  return AWSLC_PROV_CALL_END(
      &call, awslc_prov_be_cipher_set_padding(ctx->state, padding),
      OSSL_CIPHER_PARAM_PADDING);
}

const OSSL_PARAM *awslc_prov_cipher_settable_ctx_params(void *vctx,
                                                        void *provctx) {
  (void)vctx;
  (void)provctx;
  return awslc_prov_cipher_settable_ctx;
}

// libcrypto splits key and IV across init calls and passes NULL for the one it
// is not setting, so a NULL key keeps the key already set.
static int awslc_prov_cipher_init_op(AWSLC_PROV_CIPHER_CTX *ctx,
                                     const unsigned char *key, size_t keylen,
                                     const unsigned char *iv, size_t ivlen,
                                     const OSSL_PARAM params[], int encrypt) {
  const void *evp_cipher = NULL;
  size_t cipher_ivlen = 0;
  const OSSL_PARAM *pad_param = NULL;
  int padding = 0;
  AWSLC_PROV_CALL call;

  if (ctx == NULL) {
    return 0;
  }
  evp_cipher = ctx->cipher->evp_cipher();
  cipher_ivlen = awslc_prov_be_cipher_iv_length(evp_cipher);
  // AWS-LC reads its own lengths from these pointers.
  if (key != NULL && keylen != awslc_prov_be_cipher_key_length(evp_cipher)) {
    AWSLC_PROV_ERROR_RAISE(ctx->provctx, AWSLC_PROV_R_INVALID_PARAMETER,
                           OSSL_CIPHER_PARAM_KEYLEN);
    return 0;
  }
  if (iv != NULL && cipher_ivlen != 0 && ivlen != cipher_ivlen) {
    AWSLC_PROV_ERROR_RAISE(ctx->provctx, AWSLC_PROV_R_INVALID_PARAMETER,
                           OSSL_CIPHER_PARAM_IVLEN);
    return 0;
  }

  if (!awslc_prov_cipher_refuse_num(ctx, params) ||
      !awslc_prov_cipher_check_keylen(
          ctx->provctx, params, awslc_prov_be_cipher_key_length(evp_cipher)) ||
      !awslc_prov_cipher_get_padding(ctx, params, &pad_param, &padding) ||
      !awslc_prov_cipher_set_tls_params(ctx, params)) {
    return 0;
  }

  awslc_prov_call_begin(&call, ctx->provctx);
  if (!AWSLC_PROV_CALL_END(&call,
                           awslc_prov_be_cipher_init(ctx->state, key, keylen,
                                                     iv, ivlen, encrypt) &&
                               (pad_param == NULL ||
                                awslc_prov_be_cipher_set_padding(ctx->state,
                                                                 padding)),
                           ctx->cipher->name)) {
    return 0;
  }
  if (key != NULL) {
    ctx->key_set = 1;
  }
  ctx->fips_approved = awslc_prov_ctx_is_fips(ctx->provctx);
  return 1;
}

int awslc_prov_cipher_encrypt_init(void *vctx, const unsigned char *key,
                                   size_t keylen, const unsigned char *iv,
                                   size_t ivlen, const OSSL_PARAM params[]) {
  return awslc_prov_cipher_init_op((AWSLC_PROV_CIPHER_CTX *)vctx, key, keylen,
                                   iv, ivlen, params, 1);
}

int awslc_prov_cipher_decrypt_init(void *vctx, const unsigned char *key,
                                   size_t keylen, const unsigned char *iv,
                                   size_t ivlen, const OSSL_PARAM params[]) {
  return awslc_prov_cipher_init_op((AWSLC_PROV_CIPHER_CTX *)vctx, key, keylen,
                                   iv, ivlen, params, 0);
}

// AWS-LC has no notion of a missing key and would run on an unset schedule.
static int awslc_prov_cipher_ready(const AWSLC_PROV_CIPHER_CTX *ctx,
                                   const size_t *outl) {
  if (ctx == NULL) {
    return 0;
  }
  if (!ctx->key_set || outl == NULL) {
    AWSLC_PROV_ERROR_RAISE(ctx->provctx, AWSLC_PROV_R_INVALID_PARAMETER,
                           ctx->cipher->name);
    return 0;
  }
  return 1;
}

// Closes |call| around a backend output call, which reports a short |outsize|
// as |required| bytes past it. Output is published only when this returns 1,
// and only an operation that |finishes| asks AWS-LC for its FIPS verdict.
static int awslc_prov_cipher_call_end(AWSLC_PROV_CIPHER_CTX *ctx,
                                      AWSLC_PROV_CALL *call, int ok,
                                      unsigned char *out, size_t required,
                                      size_t outsize, int finishes) {
  int published = 0;

  if (!ok && required > outsize) {
    (void)AWSLC_PROV_CALL_END(call, 1, NULL);
    AWSLC_PROV_ERROR_RAISE(ctx->provctx, AWSLC_PROV_R_OUTPUT_BUFFER_TOO_SMALL,
                           ctx->cipher->name);
    return 0;
  }
  if (!finishes) {
    published = AWSLC_PROV_CALL_END(call, ok, ctx->cipher->name);
  } else {
    published = AWSLC_PROV_CALL_END_CHECK_APPROVED(
        call, ok, ctx->cipher->name,
        awslc_prov_be_cipher_encrypting(ctx->state)
            ? AWSLC_PROV_ENCRYPT_OPERATION_DESCRIPTION
            : AWSLC_PROV_DECRYPT_OPERATION_DESCRIPTION,
        &ctx->fips_approved);
  }
  if (!published && out != NULL) {
    awslc_prov_cleanse(out, required < outsize ? required : outsize);
  }
  return published;
}

// One whole TLS record, which finishes an operation: no final follows it. The
// explicit IV that versions after TLS 1.0 put first is passed through like data
// and left out of a decrypted record's length.
static int awslc_prov_cipher_tls_record(AWSLC_PROV_CIPHER_CTX *ctx,
                                        unsigned char *out, size_t *outl,
                                        size_t outsize, const unsigned char *in,
                                        size_t inl) {
  size_t iv_len =
      ctx->tls_version == TLS1_VERSION
          ? 0
          : awslc_prov_be_cipher_iv_length(ctx->cipher->evp_cipher());
  const int encrypting = awslc_prov_be_cipher_encrypting(ctx->state);
  size_t produced = 0;
  AWSLC_PROV_CALL call;

  awslc_prov_call_begin(&call, ctx->provctx);
  int ok = encrypting ? awslc_prov_be_cipher_tls_encrypt(
                            ctx->state, out, &produced, outsize, in, inl)
                      : awslc_prov_be_cipher_tls_decrypt(
                            ctx->state, out, &produced, outsize, in, inl,
                            iv_len, ctx->tls_mac, ctx->tls_mac_size);
  // A decrypted record wrote |inl| bytes. The length it reports is secret until
  // libssl has checked the MAC, so nothing here may depend on it.
  if (!awslc_prov_cipher_call_end(ctx, &call, ok, out,
                                  encrypting ? produced : inl, outsize, 1)) {
    return 0;
  }
  *outl = produced;
  return 1;
}

int awslc_prov_cipher_update_op(void *vctx, unsigned char *out, size_t *outl,
                                size_t outsize, const unsigned char *in,
                                size_t inl) {
  AWSLC_PROV_CIPHER_CTX *ctx = (AWSLC_PROV_CIPHER_CTX *)vctx;
  size_t produced = 0;
  AWSLC_PROV_CALL call;

  if (!awslc_prov_cipher_ready(ctx, outl)) {
    return 0;
  }
  if (ctx->tls_version != 0) {
    return awslc_prov_cipher_tls_record(ctx, out, outl, outsize, in, inl);
  }
  awslc_prov_call_begin(&call, ctx->provctx);
  int ok =
      awslc_prov_be_cipher_update(ctx->state, out, &produced, outsize, in, inl);
  if (!awslc_prov_cipher_call_end(ctx, &call, ok, out, produced, outsize, 0)) {
    return 0;
  }
  *outl = produced;
  return 1;
}

int awslc_prov_cipher_final_op(void *vctx, unsigned char *out, size_t *outl,
                               size_t outsize) {
  AWSLC_PROV_CIPHER_CTX *ctx = (AWSLC_PROV_CIPHER_CTX *)vctx;
  size_t produced = 0;
  AWSLC_PROV_CALL call;

  if (!awslc_prov_cipher_ready(ctx, outl)) {
    return 0;
  }
  if (ctx->tls_version != 0) {
    AWSLC_PROV_ERROR_RAISE(ctx->provctx, AWSLC_PROV_R_INVALID_PARAMETER,
                           OSSL_CIPHER_PARAM_TLS_VERSION);
    return 0;
  }
  awslc_prov_call_begin(&call, ctx->provctx);
  int ok = awslc_prov_be_cipher_final(ctx->state, out, &produced, outsize);
  if (!awslc_prov_cipher_call_end(ctx, &call, ok, out, produced, outsize, 1)) {
    return 0;
  }
  *outl = produced;
  return 1;
}

int awslc_prov_cipher_cipher_op(void *vctx, unsigned char *out, size_t *outl,
                                size_t outsize, const unsigned char *in,
                                size_t inl) {
  AWSLC_PROV_CIPHER_CTX *ctx = (AWSLC_PROV_CIPHER_CTX *)vctx;
  size_t produced = 0;
  AWSLC_PROV_CALL call;

  if (!awslc_prov_cipher_ready(ctx, outl)) {
    return 0;
  }
  // The raw pass neither buffers nor pads, and AWS-LC leaves a partial block
  // undefined, so ECB and CBC take only whole blocks.
  size_t block = awslc_prov_be_cipher_block_size(ctx->cipher->evp_cipher());
  if (block > 1 && inl % block != 0) {
    AWSLC_PROV_ERROR_RAISE(ctx->provctx, AWSLC_PROV_R_INVALID_PARAMETER,
                           ctx->cipher->name);
    return 0;
  }
  awslc_prov_call_begin(&call, ctx->provctx);
  int ok =
      awslc_prov_be_cipher_cipher(ctx->state, out, &produced, outsize, in, inl);
  if (!awslc_prov_cipher_call_end(ctx, &call, ok, out, produced, outsize, 1)) {
    return 0;
  }
  *outl = produced;
  return 1;
}
