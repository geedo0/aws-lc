// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

// Front side: the context every KDF starts with, which holds its inputs between
// set_ctx_params and derive, and the slots that treat KDFs alike.

#include <openssl/core_names.h>
#include <openssl/params.h>

#include <stdint.h>
#include <string.h>

#include "boundary.h"
#include "frontend/operations/kdfs/kdfs.h"
#include "frontend/provider.h"
#include "frontend/utils.h"

void awslc_prov_kdf_input_clear(AWSLC_PROV_KDF_INPUT *input) {
  awslc_prov_clear_free(input->data, input->len);
  input->data = NULL;
  input->len = 0;
}

// Appends |len| bytes at |data| to |input|, setting it when it was unset.
static int awslc_prov_kdf_input_extend(const AWSLC_PROV_CTX *provctx,
                                       AWSLC_PROV_KDF_INPUT *input,
                                       const void *data, size_t len,
                                       const char *key) {
  const size_t total = input->len + len;
  unsigned char *joined = NULL;
  AWSLC_PROV_CALL call;

  if ((data == NULL && len != 0) || total < len) {
    AWSLC_PROV_ERROR_RAISE(provctx, AWSLC_PROV_R_INVALID_PARAMETER, key);
    return 0;
  }
  if (input->data != NULL && len == 0) {
    return 1;
  }
  awslc_prov_call_begin(&call, provctx);
  joined = awslc_prov_zalloc(total == 0 ? 1 : total);
  if (!AWSLC_PROV_CALL_END(&call, joined != NULL, key)) {
    return 0;
  }
  if (input->len != 0) {
    memcpy(joined, input->data, input->len);
  }
  if (len != 0) {
    memcpy(joined + input->len, data, len);
  }
  awslc_prov_kdf_input_clear(input);
  input->data = joined;
  input->len = total;
  return 1;
}

static int awslc_prov_kdf_input_extend_param(const AWSLC_PROV_CTX *provctx,
                                             AWSLC_PROV_KDF_INPUT *input,
                                             const OSSL_PARAM *p) {
  // OSSL_PARAM_get_octet_string_ptr also takes an OSSL_PARAM_OCTET_PTR, and
  // crashes on one with NULL data.
  if (p->data_type != OSSL_PARAM_OCTET_STRING) {
    AWSLC_PROV_ERROR_RAISE(provctx, AWSLC_PROV_R_INVALID_PARAMETER, p->key);
    return 0;
  }
  return awslc_prov_kdf_input_extend(provctx, input, p->data, p->data_size,
                                     p->key);
}

// Copies |src| into the unset |dst|.
static int awslc_prov_kdf_input_dup(const AWSLC_PROV_CTX *provctx,
                                    AWSLC_PROV_KDF_INPUT *dst,
                                    const AWSLC_PROV_KDF_INPUT *src) {
  return src->data == NULL ||
         awslc_prov_kdf_input_extend(provctx, dst, src->data, src->len, NULL);
}

// A context of |size| bytes for the KDF |name|, all zero past the first three
// members, or NULL.
static AWSLC_PROV_KDF_CTX *awslc_prov_kdf_alloc(const AWSLC_PROV_CTX *provctx,
                                                const char *name, size_t size) {
  AWSLC_PROV_KDF_CTX *ctx = NULL;
  AWSLC_PROV_CALL call;

  awslc_prov_call_begin(&call, provctx);
  ctx = awslc_prov_zalloc(size);
  if (!AWSLC_PROV_CALL_END(&call, ctx != NULL, name)) {
    return NULL;
  }
  ctx->provctx = provctx;
  ctx->name = name;
  ctx->size = size;
  return ctx;
}

void *awslc_prov_kdf_newctx(void *provctx, const char *name, size_t size) {
  AWSLC_PROV_KDF_CTX *ctx = awslc_prov_kdf_alloc(provctx, name, size);

  if (ctx != NULL) {
    ctx->fips_approved = awslc_prov_ctx_is_fips(ctx->provctx);
  }
  return ctx;
}

void awslc_prov_kdf_reset(void *vctx) {
  AWSLC_PROV_KDF_CTX *ctx = (AWSLC_PROV_KDF_CTX *)vctx;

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
  ctx->fips_approved = awslc_prov_ctx_is_fips(ctx->provctx);
  memset(ctx + 1, 0, ctx->size - sizeof(*ctx));
}

void awslc_prov_kdf_freectx(void *vctx) {
  AWSLC_PROV_KDF_CTX *ctx = (AWSLC_PROV_KDF_CTX *)vctx;

  if (ctx == NULL) {
    return;
  }
  awslc_prov_kdf_reset(ctx);
  awslc_prov_clear_free(ctx, ctx->size);
}

void *awslc_prov_kdf_dupctx(void *vctx) {
  const AWSLC_PROV_KDF_CTX *ctx = (const AWSLC_PROV_KDF_CTX *)vctx;
  AWSLC_PROV_KDF_CTX *copy = NULL;

  if (ctx == NULL) {
    return NULL;
  }
  copy = awslc_prov_kdf_alloc(ctx->provctx, ctx->name, ctx->size);
  if (copy == NULL) {
    return NULL;
  }
  copy->digest = ctx->digest;
  copy->fips_approved = ctx->fips_approved;
  memcpy(copy + 1, ctx + 1, ctx->size - sizeof(*ctx));
  if (!awslc_prov_kdf_input_dup(ctx->provctx, &copy->key, &ctx->key) ||
      !awslc_prov_kdf_input_dup(ctx->provctx, &copy->salt, &ctx->salt) ||
      !awslc_prov_kdf_input_dup(ctx->provctx, &copy->info, &ctx->info) ||
      !awslc_prov_kdf_input_dup(ctx->provctx, &copy->prefix, &ctx->prefix) ||
      !awslc_prov_kdf_input_dup(ctx->provctx, &copy->label, &ctx->label) ||
      !awslc_prov_kdf_input_dup(ctx->provctx, &copy->data, &ctx->data)) {
    awslc_prov_kdf_freectx(copy);
    return NULL;
  }
  return copy;
}

int awslc_prov_kdf_input_set_or_empty(const AWSLC_PROV_CTX *provctx,
                                      const OSSL_PARAM params[],
                                      const char *key,
                                      AWSLC_PROV_KDF_INPUT *input) {
  const OSSL_PARAM *p = OSSL_PARAM_locate_const(params, key);

  if (p == NULL) {
    return 1;
  }
  awslc_prov_kdf_input_clear(input);
  return awslc_prov_kdf_input_extend_param(provctx, input, p);
}

int awslc_prov_kdf_input_set(const AWSLC_PROV_CTX *provctx,
                             const OSSL_PARAM params[], const char *key,
                             AWSLC_PROV_KDF_INPUT *input) {
  const OSSL_PARAM *p = OSSL_PARAM_locate_const(params, key);

  // OpenSSL reads NULL data as a missing value, even at zero length.
  if (p != NULL && p->data == NULL) {
    awslc_prov_kdf_input_clear(input);
    AWSLC_PROV_ERROR_RAISE(provctx, AWSLC_PROV_R_INVALID_PARAMETER, key);
    return 0;
  }
  return awslc_prov_kdf_input_set_or_empty(provctx, params, key, input);
}

int awslc_prov_kdf_input_append(const AWSLC_PROV_CTX *provctx,
                                const OSSL_PARAM params[], const char *key,
                                AWSLC_PROV_KDF_INPUT *input) {
  for (const OSSL_PARAM *p = OSSL_PARAM_locate_const(params, key); p != NULL;
       p = OSSL_PARAM_locate_const(p + 1, key)) {
    if (!awslc_prov_kdf_input_extend_param(provctx, input, p)) {
      return 0;
    }
  }
  return 1;
}

static const OSSL_PARAM awslc_prov_kdf_gettable[] = {
    OSSL_PARAM_size_t(OSSL_KDF_PARAM_SIZE, NULL),
    OSSL_PARAM_int(OSSL_KDF_PARAM_FIPS_APPROVED_INDICATOR, NULL),
    OSSL_PARAM_END};

int awslc_prov_kdf_get_ctx_params(void *vctx, OSSL_PARAM params[]) {
  const AWSLC_PROV_KDF_CTX *ctx = (const AWSLC_PROV_KDF_CTX *)vctx;

  return ctx != NULL &&
         awslc_prov_param_set_size_t(ctx->provctx, params, OSSL_KDF_PARAM_SIZE,
                                     SIZE_MAX) &&
         awslc_prov_param_set_int(ctx->provctx, params,
                                  OSSL_KDF_PARAM_FIPS_APPROVED_INDICATOR,
                                  ctx->fips_approved);
}

const OSSL_PARAM *awslc_prov_kdf_gettable_ctx_params(void *vctx,
                                                     void *provctx) {
  (void)vctx;
  (void)provctx;
  return awslc_prov_kdf_gettable;
}
