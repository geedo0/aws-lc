// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

// Front side: HKDF and the TLS 1.3 KDF, which share a context.

#include <openssl/core_names.h>
#include <openssl/kdf.h>
#include <openssl/params.h>

#include <stdint.h>
#include <string.h>
#include <strings.h>

#include "boundary.h"
#include "boundary/operations/hkdf.h"
#include "boundary/utils.h"
#include "frontend/operations/kdfs/kdfs.h"
#include "frontend/provider.h"
#include "frontend/utils.h"

#define AWSLC_PROV_HKDF_NAME "HKDF"
#define AWSLC_PROV_TLS13_KDF_NAME "TLS13-KDF"

typedef struct {
  const AWSLC_PROV_CTX *provctx;
  // Canonical name, or NULL until set.
  const char *digest;
  // EVP_KDF_HKDF_MODE_*. Zero, the initial value, is EXTRACT_AND_EXPAND.
  int mode;
  AWSLC_PROV_KDF_INPUT key;
  AWSLC_PROV_KDF_INPUT salt;
  AWSLC_PROV_KDF_INPUT info;
  // TLS13-KDF only.
  AWSLC_PROV_KDF_INPUT prefix;
  AWSLC_PROV_KDF_INPUT label;
  AWSLC_PROV_KDF_INPUT data;
  int fips_approved;
} AWSLC_PROV_HKDF_CTX;

static const struct {
  const char *name;
  int mode;
} awslc_prov_hkdf_modes[] = {
    {"EXTRACT_AND_EXPAND", EVP_KDF_HKDF_MODE_EXTRACT_AND_EXPAND},
    {"EXTRACT_ONLY", EVP_KDF_HKDF_MODE_EXTRACT_ONLY},
    {"EXPAND_ONLY", EVP_KDF_HKDF_MODE_EXPAND_ONLY},
};

// OSSL_KDF_PARAM_PROPERTIES is accepted and ignored: the digests are AWS-LC's
// own, so there is nothing to fetch.
static const OSSL_PARAM awslc_prov_hkdf_settable[] = {
    OSSL_PARAM_utf8_string(OSSL_KDF_PARAM_MODE, NULL, 0),
    OSSL_PARAM_int(OSSL_KDF_PARAM_MODE, NULL),
    OSSL_PARAM_utf8_string(OSSL_KDF_PARAM_PROPERTIES, NULL, 0),
    OSSL_PARAM_utf8_string(OSSL_KDF_PARAM_DIGEST, NULL, 0),
    OSSL_PARAM_octet_string(OSSL_KDF_PARAM_KEY, NULL, 0),
    OSSL_PARAM_octet_string(OSSL_KDF_PARAM_SALT, NULL, 0),
    OSSL_PARAM_octet_string(OSSL_KDF_PARAM_INFO, NULL, 0),
    OSSL_PARAM_END};

static const OSSL_PARAM awslc_prov_hkdf_gettable[] = {
    OSSL_PARAM_size_t(OSSL_KDF_PARAM_SIZE, NULL),
    OSSL_PARAM_octet_string(OSSL_KDF_PARAM_INFO, NULL, 0),
    OSSL_PARAM_int(OSSL_KDF_PARAM_FIPS_APPROVED_INDICATOR, NULL),
    OSSL_PARAM_END};

AWSLC_PROV_DECLARE_KDF_SLOTS(hkdf);

static void *awslc_prov_hkdf_newctx(void *provctx) {
  AWSLC_PROV_HKDF_CTX *ctx =
      awslc_prov_kdf_zalloc(provctx, sizeof(*ctx), AWSLC_PROV_HKDF_NAME);

  if (ctx != NULL) {
    ctx->provctx = (const AWSLC_PROV_CTX *)provctx;
    ctx->fips_approved = awslc_prov_ctx_is_fips(ctx->provctx);
  }
  return ctx;
}

static void awslc_prov_hkdf_reset(void *vctx) {
  AWSLC_PROV_HKDF_CTX *ctx = (AWSLC_PROV_HKDF_CTX *)vctx;

  if (ctx == NULL) {
    return;
  }
  awslc_prov_kdf_input_clear(&ctx->key);
  awslc_prov_kdf_input_clear(&ctx->salt);
  awslc_prov_kdf_input_clear(&ctx->info);
  awslc_prov_kdf_input_clear(&ctx->prefix);
  awslc_prov_kdf_input_clear(&ctx->label);
  awslc_prov_kdf_input_clear(&ctx->data);
  ctx->digest = NULL;
  ctx->mode = EVP_KDF_HKDF_MODE_EXTRACT_AND_EXPAND;
  ctx->fips_approved = awslc_prov_ctx_is_fips(ctx->provctx);
}

static void awslc_prov_hkdf_freectx(void *vctx) {
  awslc_prov_hkdf_reset(vctx);
  awslc_prov_clear_free(vctx, sizeof(AWSLC_PROV_HKDF_CTX));
}

static void *awslc_prov_hkdf_dupctx(void *vctx) {
  const AWSLC_PROV_HKDF_CTX *ctx = (const AWSLC_PROV_HKDF_CTX *)vctx;
  AWSLC_PROV_HKDF_CTX *copy = NULL;

  if (ctx == NULL) {
    return NULL;
  }
  copy =
      awslc_prov_kdf_zalloc(ctx->provctx, sizeof(*copy), AWSLC_PROV_HKDF_NAME);
  if (copy == NULL) {
    return NULL;
  }
  copy->provctx = ctx->provctx;
  copy->digest = ctx->digest;
  copy->mode = ctx->mode;
  copy->fips_approved = ctx->fips_approved;
  if (!awslc_prov_kdf_input_dup(ctx->provctx, &copy->key, &ctx->key) ||
      !awslc_prov_kdf_input_dup(ctx->provctx, &copy->salt, &ctx->salt) ||
      !awslc_prov_kdf_input_dup(ctx->provctx, &copy->info, &ctx->info) ||
      !awslc_prov_kdf_input_dup(ctx->provctx, &copy->prefix, &ctx->prefix) ||
      !awslc_prov_kdf_input_dup(ctx->provctx, &copy->label, &ctx->label) ||
      !awslc_prov_kdf_input_dup(ctx->provctx, &copy->data, &ctx->data)) {
    awslc_prov_hkdf_freectx(copy);
    return NULL;
  }
  return copy;
}

static int awslc_prov_hkdf_get_mode(const OSSL_PARAM *p, int *mode) {
  char name[64];
  int value = 0;
  const int by_name = p->data_type == OSSL_PARAM_UTF8_STRING;

  if (by_name ? !awslc_prov_param_get_utf8_string(p, name, sizeof(name))
              : !OSSL_PARAM_get_int(p, &value)) {
    return 0;
  }
  for (size_t i = 0; i < AWSLC_PROV_COUNT(awslc_prov_hkdf_modes); i++) {
    if (by_name ? strcasecmp(name, awslc_prov_hkdf_modes[i].name) == 0
                : value == awslc_prov_hkdf_modes[i].mode) {
      *mode = awslc_prov_hkdf_modes[i].mode;
      return 1;
    }
  }
  return 0;
}

// The params HKDF and TLS13-KDF have in common.
static int awslc_prov_hkdf_set_common_params(AWSLC_PROV_HKDF_CTX *ctx,
                                             const OSSL_PARAM params[]) {
  const OSSL_PARAM *p = OSSL_PARAM_locate_const(params, OSSL_KDF_PARAM_MODE);

  if (p != NULL && !awslc_prov_hkdf_get_mode(p, &ctx->mode)) {
    AWSLC_PROV_ERROR_RAISE(ctx->provctx, AWSLC_PROV_R_INVALID_PARAMETER,
                           OSSL_KDF_PARAM_MODE);
    return 0;
  }
  return awslc_prov_param_get_digest(
             ctx->provctx,
             OSSL_PARAM_locate_const(params, OSSL_KDF_PARAM_DIGEST),
             &ctx->digest) &&
         awslc_prov_kdf_input_set(ctx->provctx, params, OSSL_KDF_PARAM_KEY,
                                  &ctx->key) &&
         awslc_prov_kdf_input_set(ctx->provctx, params, OSSL_KDF_PARAM_SALT,
                                  &ctx->salt);
}

static int awslc_prov_hkdf_set_ctx_params(void *vctx,
                                          const OSSL_PARAM params[]) {
  AWSLC_PROV_HKDF_CTX *ctx = (AWSLC_PROV_HKDF_CTX *)vctx;

  if (ctx == NULL || !awslc_prov_hkdf_set_common_params(ctx, params)) {
    return 0;
  }
  // The info params in one call concatenate, and replace those of earlier
  // calls.
  if (OSSL_PARAM_locate_const(params, OSSL_KDF_PARAM_INFO) != NULL) {
    awslc_prov_kdf_input_clear(&ctx->info);
  }
  return awslc_prov_kdf_input_append(ctx->provctx, params, OSSL_KDF_PARAM_INFO,
                                     &ctx->info);
}

static const OSSL_PARAM *awslc_prov_hkdf_settable_ctx_params(void *vctx,
                                                             void *provctx) {
  (void)vctx;
  (void)provctx;
  return awslc_prov_hkdf_settable;
}

static int awslc_prov_hkdf_get_ctx_params(void *vctx, OSSL_PARAM params[]) {
  const AWSLC_PROV_HKDF_CTX *ctx = (const AWSLC_PROV_HKDF_CTX *)vctx;
  size_t size = SIZE_MAX;

  if (ctx == NULL) {
    return 0;
  }
  if (ctx->mode == EVP_KDF_HKDF_MODE_EXTRACT_ONLY &&
      OSSL_PARAM_locate_const(params, OSSL_KDF_PARAM_SIZE) != NULL) {
    size = awslc_prov_digest_size(ctx->digest);
    if (size == 0) {
      AWSLC_PROV_ERROR_RAISE(ctx->provctx, AWSLC_PROV_R_INVALID_PARAMETER,
                             OSSL_KDF_PARAM_DIGEST);
      return 0;
    }
  }
  // OpenSSL's string setter refuses NULL even for an empty value.
  return awslc_prov_param_set_size_t(ctx->provctx, params, OSSL_KDF_PARAM_SIZE,
                                     size) &&
         awslc_prov_param_set_octet_string(
             ctx->provctx, params, OSSL_KDF_PARAM_INFO,
             ctx->info.data == NULL ? (const void *)"" : ctx->info.data,
             ctx->info.len) &&
         awslc_prov_param_set_int(ctx->provctx, params,
                                  OSSL_KDF_PARAM_FIPS_APPROVED_INDICATOR,
                                  ctx->fips_approved);
}

static const OSSL_PARAM *awslc_prov_hkdf_gettable_ctx_params(void *vctx,
                                                             void *provctx) {
  (void)vctx;
  (void)provctx;
  return awslc_prov_hkdf_gettable;
}

// Extract writes the whole digest and OpenSSL gives derive no way to report a
// length, so the caller's buffer must be exactly that long.
static int awslc_prov_hkdf_check_extract_size(const AWSLC_PROV_HKDF_CTX *ctx,
                                              size_t outlen) {
  const size_t size = awslc_prov_digest_size(ctx->digest);

  if (outlen == size) {
    return 1;
  }
  AWSLC_PROV_ERROR_RAISE(ctx->provctx,
                         outlen < size ? AWSLC_PROV_R_OUTPUT_BUFFER_TOO_SMALL
                                       : AWSLC_PROV_R_INVALID_PARAMETER,
                         OSSL_KDF_PARAM_SIZE);
  return 0;
}

static int awslc_prov_hkdf_derive(void *vctx, unsigned char *out, size_t outlen,
                                  const OSSL_PARAM params[]) {
  AWSLC_PROV_HKDF_CTX *ctx = (AWSLC_PROV_HKDF_CTX *)vctx;
  int ok = 0;
  AWSLC_PROV_CALL call;

  if (!awslc_prov_hkdf_set_ctx_params(ctx, params)) {
    return 0;
  }
  if (ctx->digest == NULL || ctx->key.data == NULL) {
    AWSLC_PROV_ERROR_RAISE(
        ctx->provctx, AWSLC_PROV_R_INVALID_PARAMETER,
        ctx->digest == NULL ? OSSL_KDF_PARAM_DIGEST : OSSL_KDF_PARAM_KEY);
    return 0;
  }
  if (ctx->mode == EVP_KDF_HKDF_MODE_EXTRACT_ONLY &&
      !awslc_prov_hkdf_check_extract_size(ctx, outlen)) {
    return 0;
  }

  ctx->fips_approved = awslc_prov_ctx_is_fips(ctx->provctx);
  awslc_prov_call_begin(&call, ctx->provctx);
  if (ctx->mode == EVP_KDF_HKDF_MODE_EXTRACT_ONLY) {
    // AWS-LC never reports an extraction on its own approved.
    ok = AWSLC_PROV_CALL_END_UNAPPROVED(
        &call,
        awslc_prov_be_hkdf_extract(ctx->digest, ctx->key.data, ctx->key.len,
                                   ctx->salt.data, ctx->salt.len, out, outlen),
        AWSLC_PROV_HKDF_NAME, AWSLC_PROV_DERIVE_OPERATION_DESCRIPTION,
        &ctx->fips_approved);
  } else {
    ok = ctx->mode == EVP_KDF_HKDF_MODE_EXPAND_ONLY
             ? awslc_prov_be_hkdf_expand(ctx->digest, ctx->key.data,
                                         ctx->key.len, ctx->info.data,
                                         ctx->info.len, out, outlen)
             : awslc_prov_be_hkdf(ctx->digest, ctx->key.data, ctx->key.len,
                                  ctx->salt.data, ctx->salt.len, ctx->info.data,
                                  ctx->info.len, out, outlen);
    ok = AWSLC_PROV_CALL_END_CHECK_APPROVED(
        &call, ok, AWSLC_PROV_HKDF_NAME,
        AWSLC_PROV_DERIVE_OPERATION_DESCRIPTION, &ctx->fips_approved);
  }
  if (!ok) {
    awslc_prov_cleanse(out, outlen);
  }
  return ok;
}

AWSLC_PROV_KDF_DISPATCH_TABLE(hkdf);

static const OSSL_PARAM awslc_prov_tls13_kdf_settable[] = {
    OSSL_PARAM_utf8_string(OSSL_KDF_PARAM_MODE, NULL, 0),
    OSSL_PARAM_int(OSSL_KDF_PARAM_MODE, NULL),
    OSSL_PARAM_utf8_string(OSSL_KDF_PARAM_PROPERTIES, NULL, 0),
    OSSL_PARAM_utf8_string(OSSL_KDF_PARAM_DIGEST, NULL, 0),
    OSSL_PARAM_octet_string(OSSL_KDF_PARAM_KEY, NULL, 0),
    OSSL_PARAM_octet_string(OSSL_KDF_PARAM_SALT, NULL, 0),
    OSSL_PARAM_octet_string(OSSL_KDF_PARAM_PREFIX, NULL, 0),
    OSSL_PARAM_octet_string(OSSL_KDF_PARAM_LABEL, NULL, 0),
    OSSL_PARAM_octet_string(OSSL_KDF_PARAM_DATA, NULL, 0),
    OSSL_PARAM_END};

static OSSL_FUNC_kdf_derive_fn awslc_prov_tls13_kdf_derive;
static OSSL_FUNC_kdf_set_ctx_params_fn awslc_prov_tls13_kdf_set_ctx_params;
static OSSL_FUNC_kdf_settable_ctx_params_fn
    awslc_prov_tls13_kdf_settable_ctx_params;

static int awslc_prov_tls13_kdf_set_ctx_params(void *vctx,
                                               const OSSL_PARAM params[]) {
  AWSLC_PROV_HKDF_CTX *ctx = (AWSLC_PROV_HKDF_CTX *)vctx;

  if (ctx == NULL) {
    return 0;
  }
  if (params == NULL || params->key == NULL) {
    return 1;
  }
  // OpenSSL holds |data| for one call: setting anything without it clears it.
  awslc_prov_kdf_input_clear(&ctx->data);
  return awslc_prov_hkdf_set_common_params(ctx, params) &&
         awslc_prov_kdf_input_set(ctx->provctx, params, OSSL_KDF_PARAM_PREFIX,
                                  &ctx->prefix) &&
         awslc_prov_kdf_input_set(ctx->provctx, params, OSSL_KDF_PARAM_LABEL,
                                  &ctx->label) &&
         awslc_prov_kdf_input_set(ctx->provctx, params, OSSL_KDF_PARAM_DATA,
                                  &ctx->data);
}

static const OSSL_PARAM *awslc_prov_tls13_kdf_settable_ctx_params(
    void *vctx, void *provctx) {
  (void)vctx;
  (void)provctx;
  return awslc_prov_tls13_kdf_settable;
}

// The param that keeps |ctx| from deriving, or NULL. AWS-LC writes the RFC 8446
// prefix itself and has no way to change it.
static const char *awslc_prov_tls13_kdf_bad_param(
    const AWSLC_PROV_HKDF_CTX *ctx) {
  static const char kPrefix[] = "tls13 ";
  const size_t prefix_len = sizeof(kPrefix) - 1;
  const int expand = ctx->mode == EVP_KDF_HKDF_MODE_EXPAND_ONLY;

  if (ctx->mode == EVP_KDF_HKDF_MODE_EXTRACT_AND_EXPAND) {
    return OSSL_KDF_PARAM_MODE;
  }
  if (ctx->digest == NULL) {
    return OSSL_KDF_PARAM_DIGEST;
  }
  if (expand && ctx->key.data == NULL) {
    return OSSL_KDF_PARAM_KEY;
  }
  if ((expand || ctx->salt.data != NULL) &&
      (ctx->prefix.len != prefix_len ||
       memcmp(ctx->prefix.data, kPrefix, prefix_len) != 0)) {
    return OSSL_KDF_PARAM_PREFIX;
  }
  return NULL;
}

static int awslc_prov_tls13_kdf_derive(void *vctx, unsigned char *out,
                                       size_t outlen,
                                       const OSSL_PARAM params[]) {
  AWSLC_PROV_HKDF_CTX *ctx = (AWSLC_PROV_HKDF_CTX *)vctx;
  const char *bad_param = NULL;
  int ok = 0;
  AWSLC_PROV_CALL call;

  if (!awslc_prov_tls13_kdf_set_ctx_params(ctx, params)) {
    return 0;
  }
  bad_param = awslc_prov_tls13_kdf_bad_param(ctx);
  if (bad_param != NULL) {
    AWSLC_PROV_ERROR_RAISE(ctx->provctx, AWSLC_PROV_R_INVALID_PARAMETER,
                           bad_param);
    return 0;
  }
  if (ctx->mode == EVP_KDF_HKDF_MODE_EXTRACT_ONLY &&
      !awslc_prov_hkdf_check_extract_size(ctx, outlen)) {
    return 0;
  }

  ctx->fips_approved = awslc_prov_ctx_is_fips(ctx->provctx);
  awslc_prov_call_begin(&call, ctx->provctx);
  if (ctx->mode == EVP_KDF_HKDF_MODE_EXTRACT_ONLY) {
    // AWS-LC approves the expansion that makes the salt, but never the
    // extraction.
    ok = AWSLC_PROV_CALL_END_UNAPPROVED(
        &call,
        awslc_prov_be_tls13_kdf_extract(
            ctx->digest, ctx->key.data, ctx->key.len, ctx->salt.data,
            ctx->salt.len, ctx->label.data, ctx->label.len, out, outlen),
        AWSLC_PROV_TLS13_KDF_NAME, AWSLC_PROV_DERIVE_OPERATION_DESCRIPTION,
        &ctx->fips_approved);
  } else {
    ok = AWSLC_PROV_CALL_END_CHECK_APPROVED(
        &call,
        awslc_prov_be_tls13_kdf_expand(
            ctx->digest, ctx->key.data, ctx->key.len, ctx->label.data,
            ctx->label.len, ctx->data.data, ctx->data.len, out, outlen),
        AWSLC_PROV_TLS13_KDF_NAME, AWSLC_PROV_DERIVE_OPERATION_DESCRIPTION,
        &ctx->fips_approved);
  }
  if (!ok) {
    awslc_prov_cleanse(out, outlen);
  }
  return ok;
}

const OSSL_DISPATCH awslc_prov_tls13_kdf_functions[] = {
    {OSSL_FUNC_KDF_NEWCTX, (void (*)(void))awslc_prov_hkdf_newctx},
    {OSSL_FUNC_KDF_DUPCTX, (void (*)(void))awslc_prov_hkdf_dupctx},
    {OSSL_FUNC_KDF_FREECTX, (void (*)(void))awslc_prov_hkdf_freectx},
    {OSSL_FUNC_KDF_RESET, (void (*)(void))awslc_prov_hkdf_reset},
    {OSSL_FUNC_KDF_DERIVE, (void (*)(void))awslc_prov_tls13_kdf_derive},
    {OSSL_FUNC_KDF_GET_CTX_PARAMS,
     (void (*)(void))awslc_prov_hkdf_get_ctx_params},
    {OSSL_FUNC_KDF_GETTABLE_CTX_PARAMS,
     (void (*)(void))awslc_prov_hkdf_gettable_ctx_params},
    {OSSL_FUNC_KDF_SET_CTX_PARAMS,
     (void (*)(void))awslc_prov_tls13_kdf_set_ctx_params},
    {OSSL_FUNC_KDF_SETTABLE_CTX_PARAMS,
     (void (*)(void))awslc_prov_tls13_kdf_settable_ctx_params},
    OSSL_DISPATCH_END};
