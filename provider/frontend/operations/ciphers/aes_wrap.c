// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

// Front side: AES key wrap (RFC 3394) and key wrap with padding (RFC 5649).
// Each update wraps or unwraps one whole key, and final writes nothing.

#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/params.h>

#include <stdint.h>
#include <string.h>

#include "boundary.h"
#include "boundary/operations/aes.h"
#include "frontend/operations/ciphers/ciphers.h"
#include "frontend/provider.h"
#include "frontend/utils.h"

#define AWSLC_PROV_AES_WRAP_MAX_KEY_LEN 32
#define AWSLC_PROV_AES_WRAP_BLOCK_LEN 8
#define AWSLC_PROV_AES_WRAP_IV_LEN 8
#define AWSLC_PROV_AES_WRAP_PAD_IV_LEN 4

typedef struct {
  // OpenSSL's canonical name, the first in its AWSLC_PROV_NAMES_* string.
  const char *name;
  size_t key_len;
  size_t iv_len;
  int padded;
} AWSLC_PROV_AES_WRAP;

typedef struct {
  AWSLC_PROV_CTX *provctx;
  const AWSLC_PROV_AES_WRAP *wrap;
  unsigned char key[AWSLC_PROV_AES_WRAP_MAX_KEY_LEN];
  unsigned char iv[AWSLC_PROV_AES_WRAP_IV_LEN];
  int key_set;
  int iv_set;
  int encrypting;
  int fips_approved;
} AWSLC_PROV_AES_WRAP_CTX;

static OSSL_FUNC_cipher_freectx_fn awslc_prov_aes_wrap_freectx;
static OSSL_FUNC_cipher_dupctx_fn awslc_prov_aes_wrap_dupctx;
static OSSL_FUNC_cipher_encrypt_init_fn awslc_prov_aes_wrap_encrypt_init;
static OSSL_FUNC_cipher_decrypt_init_fn awslc_prov_aes_wrap_decrypt_init;
static OSSL_FUNC_cipher_update_fn awslc_prov_aes_wrap_update;
static OSSL_FUNC_cipher_final_fn awslc_prov_aes_wrap_final;
static OSSL_FUNC_cipher_get_ctx_params_fn awslc_prov_aes_wrap_get_ctx_params;
static OSSL_FUNC_cipher_set_ctx_params_fn awslc_prov_aes_wrap_set_ctx_params;
static OSSL_FUNC_cipher_settable_ctx_params_fn
    awslc_prov_aes_wrap_settable_ctx_params;

static void *awslc_prov_aes_wrap_newctx(void *provctx,
                                        const AWSLC_PROV_AES_WRAP *wrap) {
  AWSLC_PROV_AES_WRAP_CTX *ctx = NULL;
  AWSLC_PROV_CALL call;

  awslc_prov_call_begin(&call, provctx);
  ctx = awslc_prov_zalloc(sizeof(*ctx));
  if (!AWSLC_PROV_CALL_END(&call, ctx != NULL, wrap->name)) {
    return NULL;
  }
  ctx->provctx = (AWSLC_PROV_CTX *)provctx;
  ctx->wrap = wrap;
  ctx->fips_approved = awslc_prov_ctx_is_fips(ctx->provctx);
  return ctx;
}

static void awslc_prov_aes_wrap_freectx(void *vctx) {
  awslc_prov_clear_free(vctx, sizeof(AWSLC_PROV_AES_WRAP_CTX));
}

static void *awslc_prov_aes_wrap_dupctx(void *vctx) {
  const AWSLC_PROV_AES_WRAP_CTX *ctx = (const AWSLC_PROV_AES_WRAP_CTX *)vctx;
  AWSLC_PROV_AES_WRAP_CTX *copy = NULL;

  if (ctx == NULL) {
    return NULL;
  }
  copy = awslc_prov_aes_wrap_newctx(ctx->provctx, ctx->wrap);
  if (copy != NULL) {
    *copy = *ctx;
  }
  return copy;
}

static int awslc_prov_aes_wrap_get_params(OSSL_PARAM params[],
                                          const AWSLC_PROV_AES_WRAP *wrap) {
  return awslc_prov_cipher_report_params(params, EVP_CIPH_WRAP_MODE,
                                         wrap->key_len, wrap->iv_len,
                                         AWSLC_PROV_AES_WRAP_BLOCK_LEN,
                                         /*custom_iv=*/1, /*aead=*/0);
}

static int awslc_prov_aes_wrap_get_ctx_params(void *vctx, OSSL_PARAM params[]) {
  const AWSLC_PROV_AES_WRAP_CTX *ctx = (const AWSLC_PROV_AES_WRAP_CTX *)vctx;

  if (ctx == NULL) {
    return 0;
  }
  return awslc_prov_param_set_size_t(ctx->provctx, params,
                                     OSSL_CIPHER_PARAM_KEYLEN,
                                     ctx->wrap->key_len) &&
         awslc_prov_param_set_size_t(ctx->provctx, params,
                                     OSSL_CIPHER_PARAM_IVLEN,
                                     ctx->wrap->iv_len) &&
         awslc_prov_param_set_uint(ctx->provctx, params,
                                   OSSL_CIPHER_PARAM_PADDING,
                                   ctx->wrap->padded) &&
         awslc_prov_cipher_set_iv_param(ctx->provctx, params,
                                        OSSL_CIPHER_PARAM_IV, ctx->iv,
                                        ctx->wrap->iv_len) &&
         awslc_prov_cipher_set_iv_param(ctx->provctx, params,
                                        OSSL_CIPHER_PARAM_UPDATED_IV, ctx->iv,
                                        ctx->wrap->iv_len) &&
         awslc_prov_param_set_uint(ctx->provctx, params, OSSL_CIPHER_PARAM_NUM,
                                   0) &&
         awslc_prov_param_set_int(ctx->provctx, params,
                                  OSSL_CIPHER_PARAM_FIPS_APPROVED_INDICATOR,
                                  ctx->fips_approved);
}

// Padding is the algorithm's here, not the caller's, so the padding parameter
// EVP_CIPHER_CTX_set_padding sends to every cipher changes nothing.
static int awslc_prov_aes_wrap_set_ctx_params(void *vctx,
                                              const OSSL_PARAM params[]) {
  const AWSLC_PROV_AES_WRAP_CTX *ctx = (const AWSLC_PROV_AES_WRAP_CTX *)vctx;

  return ctx != NULL && awslc_prov_cipher_check_keylen(ctx->provctx, params,
                                                       ctx->wrap->key_len);
}

static const OSSL_PARAM *awslc_prov_aes_wrap_settable_ctx_params(
    void *vctx, void *provctx) {
  static const OSSL_PARAM kSettable[] = {
      OSSL_PARAM_size_t(OSSL_CIPHER_PARAM_KEYLEN, NULL), OSSL_PARAM_END};

  (void)vctx;
  (void)provctx;
  return kSettable;
}

// AWS-LC's padded functions use RFC 5649's constant and take no other.
static int awslc_prov_aes_wrap_iv_supported(const AWSLC_PROV_AES_WRAP *wrap,
                                            const unsigned char *iv,
                                            size_t ivlen) {
  static const unsigned char kPadIv[AWSLC_PROV_AES_WRAP_PAD_IV_LEN] = {
      0xa6, 0x59, 0x59, 0xa6};

  return ivlen == wrap->iv_len &&
         (!wrap->padded || memcmp(iv, kPadIv, sizeof(kPadIv)) == 0);
}

static int awslc_prov_aes_wrap_init(AWSLC_PROV_AES_WRAP_CTX *ctx,
                                    const unsigned char *key, size_t keylen,
                                    const unsigned char *iv, size_t ivlen,
                                    const OSSL_PARAM params[], int encrypt) {
  if (ctx == NULL) {
    return 0;
  }
  if (key != NULL && keylen != ctx->wrap->key_len) {
    AWSLC_PROV_ERROR_RAISE(ctx->provctx, AWSLC_PROV_R_INVALID_PARAMETER,
                           OSSL_CIPHER_PARAM_KEYLEN);
    return 0;
  }
  if (iv != NULL && !awslc_prov_aes_wrap_iv_supported(ctx->wrap, iv, ivlen)) {
    AWSLC_PROV_ERROR_RAISE(ctx->provctx, AWSLC_PROV_R_INVALID_PARAMETER,
                           OSSL_CIPHER_PARAM_IV);
    return 0;
  }
  if (!awslc_prov_aes_wrap_set_ctx_params(ctx, params)) {
    return 0;
  }
  if (key != NULL) {
    memcpy(ctx->key, key, keylen);
    ctx->key_set = 1;
  }
  if (iv != NULL) {
    memcpy(ctx->iv, iv, ivlen);
    ctx->iv_set = 1;
  }
  ctx->encrypting = encrypt;
  ctx->fips_approved = awslc_prov_ctx_is_fips(ctx->provctx);
  return 1;
}

static int awslc_prov_aes_wrap_encrypt_init(
    void *vctx, const unsigned char *key, size_t keylen,
    const unsigned char *iv, size_t ivlen, const OSSL_PARAM params[]) {
  return awslc_prov_aes_wrap_init((AWSLC_PROV_AES_WRAP_CTX *)vctx, key, keylen,
                                  iv, ivlen, params, 1);
}

static int awslc_prov_aes_wrap_decrypt_init(
    void *vctx, const unsigned char *key, size_t keylen,
    const unsigned char *iv, size_t ivlen, const OSSL_PARAM params[]) {
  return awslc_prov_aes_wrap_init((AWSLC_PROV_AES_WRAP_CTX *)vctx, key, keylen,
                                  iv, ivlen, params, 0);
}

// The room |inl| bytes of input need in |*size|, which for a padded unwrap is
// the most its padding can leave. Returns 0 for a length with no output size.
static int awslc_prov_aes_wrap_output_size(const AWSLC_PROV_AES_WRAP_CTX *ctx,
                                           size_t inl, size_t *size) {
  const size_t block = AWSLC_PROV_AES_WRAP_BLOCK_LEN;

  if (!ctx->encrypting) {
    *size = inl - block;
    return inl >= block;
  }
  if (inl > SIZE_MAX - 2 * block) {
    return 0;
  }
  *size = (ctx->wrap->padded ? (inl + block - 1) / block * block : inl) + block;
  return 1;
}

static int awslc_prov_aes_wrap_update(void *vctx, unsigned char *out,
                                      size_t *outl, size_t outsize,
                                      const unsigned char *in, size_t inl) {
  AWSLC_PROV_AES_WRAP_CTX *ctx = (AWSLC_PROV_AES_WRAP_CTX *)vctx;
  size_t required = 0;
  size_t produced = 0;
  AWSLC_PROV_CALL call;
  int ok = 0;

  if (ctx == NULL || outl == NULL) {
    return 0;
  }
  if (inl == 0) {
    *outl = 0;
    return 1;
  }
  if (!awslc_prov_aes_wrap_output_size(ctx, inl, &required)) {
    AWSLC_PROV_ERROR_RAISE(ctx->provctx, AWSLC_PROV_R_INVALID_PARAMETER,
                           ctx->wrap->name);
    return 0;
  }
  // A NULL |out| asks for the size, as CMS does before allocating. AWS-LC never
  // sees that call, so the lengths it refuses are refused here.
  if (out == NULL) {
    const size_t blocks = ctx->encrypting || ctx->wrap->padded ? 2 : 3;

    if (!(ctx->encrypting && ctx->wrap->padded) &&
        (inl % AWSLC_PROV_AES_WRAP_BLOCK_LEN != 0 ||
         inl / AWSLC_PROV_AES_WRAP_BLOCK_LEN < blocks)) {
      AWSLC_PROV_ERROR_RAISE(ctx->provctx, AWSLC_PROV_R_INVALID_PARAMETER,
                             ctx->wrap->name);
      return 0;
    }
    *outl = required;
    return 1;
  }
  if (!ctx->key_set) {
    AWSLC_PROV_ERROR_RAISE(ctx->provctx, AWSLC_PROV_R_INVALID_PARAMETER,
                           ctx->wrap->name);
    return 0;
  }
  // libcrypto passes |inl| plus one block for every buffer, up to 7 bytes short
  // of what a padded wrap writes, so padding is left out of this check.
  if (outsize <
      (ctx->encrypting ? inl + AWSLC_PROV_AES_WRAP_BLOCK_LEN : required)) {
    AWSLC_PROV_ERROR_RAISE(ctx->provctx, AWSLC_PROV_R_OUTPUT_BUFFER_TOO_SMALL,
                           ctx->wrap->name);
    return 0;
  }

  awslc_prov_call_begin(&call, ctx->provctx);
  if (ctx->wrap->padded) {
    ok = awslc_prov_be_aes_wrap_pad(ctx->key, ctx->wrap->key_len,
                                    ctx->encrypting, out, &produced, required,
                                    in, inl);
  } else {
    ok = awslc_prov_be_aes_wrap(ctx->key, ctx->wrap->key_len,
                                ctx->iv_set ? ctx->iv : NULL, ctx->encrypting,
                                out, &produced, in, inl);
  }
  if (!AWSLC_PROV_CALL_END_CHECK_APPROVED(
          &call, ok, ctx->wrap->name,
          ctx->encrypting ? AWSLC_PROV_ENCRYPT_OPERATION_DESCRIPTION
                          : AWSLC_PROV_DECRYPT_OPERATION_DESCRIPTION,
          &ctx->fips_approved)) {
    // AWS-LC unwraps into |out| before it checks integrity, but refuses a wrap
    // before writing, when an in-place |out| is still the caller's key.
    if (ok || !ctx->encrypting) {
      awslc_prov_cleanse(out, required);
    }
    return 0;
  }
  *outl = produced;
  return 1;
}

static int awslc_prov_aes_wrap_final(void *vctx, unsigned char *out,
                                     size_t *outl, size_t outsize) {
  (void)vctx;
  (void)out;
  (void)outsize;
  *outl = 0;
  return 1;
}

// No CIPHER slot: EVP_Cipher then reaches update and returns 1 for success
// rather than a length, as it does for default's key wrap.
#define AWSLC_PROV_AES_WRAP_DISPATCH_TABLE(algorithm)                          \
  const OSSL_DISPATCH awslc_prov_##algorithm##_functions[] = {                 \
      {OSSL_FUNC_CIPHER_NEWCTX,                                                \
       (void (*)(void))awslc_prov_##algorithm##_newctx},                       \
      {OSSL_FUNC_CIPHER_FREECTX, (void (*)(void))awslc_prov_aes_wrap_freectx}, \
      {OSSL_FUNC_CIPHER_DUPCTX, (void (*)(void))awslc_prov_aes_wrap_dupctx},   \
      {OSSL_FUNC_CIPHER_ENCRYPT_INIT,                                          \
       (void (*)(void))awslc_prov_aes_wrap_encrypt_init},                      \
      {OSSL_FUNC_CIPHER_DECRYPT_INIT,                                          \
       (void (*)(void))awslc_prov_aes_wrap_decrypt_init},                      \
      {OSSL_FUNC_CIPHER_UPDATE, (void (*)(void))awslc_prov_aes_wrap_update},   \
      {OSSL_FUNC_CIPHER_FINAL, (void (*)(void))awslc_prov_aes_wrap_final},     \
      {OSSL_FUNC_CIPHER_GET_PARAMS,                                            \
       (void (*)(void))awslc_prov_##algorithm##_get_params},                   \
      {OSSL_FUNC_CIPHER_GETTABLE_PARAMS,                                       \
       (void (*)(void))awslc_prov_cipher_gettable_params},                     \
      {OSSL_FUNC_CIPHER_GET_CTX_PARAMS,                                        \
       (void (*)(void))awslc_prov_aes_wrap_get_ctx_params},                    \
      {OSSL_FUNC_CIPHER_GETTABLE_CTX_PARAMS,                                   \
       (void (*)(void))awslc_prov_cipher_gettable_ctx_params},                 \
      {OSSL_FUNC_CIPHER_SET_CTX_PARAMS,                                        \
       (void (*)(void))awslc_prov_aes_wrap_set_ctx_params},                    \
      {OSSL_FUNC_CIPHER_SETTABLE_CTX_PARAMS,                                   \
       (void (*)(void))awslc_prov_aes_wrap_settable_ctx_params},               \
      OSSL_DISPATCH_END}

// AES-128-WRAP

static const AWSLC_PROV_AES_WRAP awslc_prov_aes_128_wrap = {
    .name = "AES-128-WRAP",
    .key_len = 16,
    .iv_len = AWSLC_PROV_AES_WRAP_IV_LEN,
};

AWSLC_PROV_DECLARE_CIPHER_SLOTS(aes_128_wrap);

static void *awslc_prov_aes_128_wrap_newctx(void *provctx) {
  return awslc_prov_aes_wrap_newctx(provctx, &awslc_prov_aes_128_wrap);
}

static int awslc_prov_aes_128_wrap_get_params(OSSL_PARAM params[]) {
  return awslc_prov_aes_wrap_get_params(params, &awslc_prov_aes_128_wrap);
}

AWSLC_PROV_AES_WRAP_DISPATCH_TABLE(aes_128_wrap);

// AES-192-WRAP

static const AWSLC_PROV_AES_WRAP awslc_prov_aes_192_wrap = {
    .name = "AES-192-WRAP",
    .key_len = 24,
    .iv_len = AWSLC_PROV_AES_WRAP_IV_LEN,
};

AWSLC_PROV_DECLARE_CIPHER_SLOTS(aes_192_wrap);

static void *awslc_prov_aes_192_wrap_newctx(void *provctx) {
  return awslc_prov_aes_wrap_newctx(provctx, &awslc_prov_aes_192_wrap);
}

static int awslc_prov_aes_192_wrap_get_params(OSSL_PARAM params[]) {
  return awslc_prov_aes_wrap_get_params(params, &awslc_prov_aes_192_wrap);
}

AWSLC_PROV_AES_WRAP_DISPATCH_TABLE(aes_192_wrap);

// AES-256-WRAP

static const AWSLC_PROV_AES_WRAP awslc_prov_aes_256_wrap = {
    .name = "AES-256-WRAP",
    .key_len = 32,
    .iv_len = AWSLC_PROV_AES_WRAP_IV_LEN,
};

AWSLC_PROV_DECLARE_CIPHER_SLOTS(aes_256_wrap);

static void *awslc_prov_aes_256_wrap_newctx(void *provctx) {
  return awslc_prov_aes_wrap_newctx(provctx, &awslc_prov_aes_256_wrap);
}

static int awslc_prov_aes_256_wrap_get_params(OSSL_PARAM params[]) {
  return awslc_prov_aes_wrap_get_params(params, &awslc_prov_aes_256_wrap);
}

AWSLC_PROV_AES_WRAP_DISPATCH_TABLE(aes_256_wrap);

// AES-128-WRAP-PAD

static const AWSLC_PROV_AES_WRAP awslc_prov_aes_128_wrap_pad = {
    .name = "AES-128-WRAP-PAD",
    .key_len = 16,
    .iv_len = AWSLC_PROV_AES_WRAP_PAD_IV_LEN,
    .padded = 1,
};

AWSLC_PROV_DECLARE_CIPHER_SLOTS(aes_128_wrap_pad);

static void *awslc_prov_aes_128_wrap_pad_newctx(void *provctx) {
  return awslc_prov_aes_wrap_newctx(provctx, &awslc_prov_aes_128_wrap_pad);
}

static int awslc_prov_aes_128_wrap_pad_get_params(OSSL_PARAM params[]) {
  return awslc_prov_aes_wrap_get_params(params, &awslc_prov_aes_128_wrap_pad);
}

AWSLC_PROV_AES_WRAP_DISPATCH_TABLE(aes_128_wrap_pad);

// AES-192-WRAP-PAD

static const AWSLC_PROV_AES_WRAP awslc_prov_aes_192_wrap_pad = {
    .name = "AES-192-WRAP-PAD",
    .key_len = 24,
    .iv_len = AWSLC_PROV_AES_WRAP_PAD_IV_LEN,
    .padded = 1,
};

AWSLC_PROV_DECLARE_CIPHER_SLOTS(aes_192_wrap_pad);

static void *awslc_prov_aes_192_wrap_pad_newctx(void *provctx) {
  return awslc_prov_aes_wrap_newctx(provctx, &awslc_prov_aes_192_wrap_pad);
}

static int awslc_prov_aes_192_wrap_pad_get_params(OSSL_PARAM params[]) {
  return awslc_prov_aes_wrap_get_params(params, &awslc_prov_aes_192_wrap_pad);
}

AWSLC_PROV_AES_WRAP_DISPATCH_TABLE(aes_192_wrap_pad);

// AES-256-WRAP-PAD

static const AWSLC_PROV_AES_WRAP awslc_prov_aes_256_wrap_pad = {
    .name = "AES-256-WRAP-PAD",
    .key_len = 32,
    .iv_len = AWSLC_PROV_AES_WRAP_PAD_IV_LEN,
    .padded = 1,
};

AWSLC_PROV_DECLARE_CIPHER_SLOTS(aes_256_wrap_pad);

static void *awslc_prov_aes_256_wrap_pad_newctx(void *provctx) {
  return awslc_prov_aes_wrap_newctx(provctx, &awslc_prov_aes_256_wrap_pad);
}

static int awslc_prov_aes_256_wrap_pad_get_params(OSSL_PARAM params[]) {
  return awslc_prov_aes_wrap_get_params(params, &awslc_prov_aes_256_wrap_pad);
}

AWSLC_PROV_AES_WRAP_DISPATCH_TABLE(aes_256_wrap_pad);
