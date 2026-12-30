// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

// Front side: digest-class parameter handling, common to every family, and the
// generic digest slots, over any algorithm whose row names an AWS-LC EVP_MD.

#include <openssl/core_names.h>
#include <openssl/params.h>

#include "boundary.h"
#include "boundary/digests.h"
#include "frontend/operations/digests/digests.h"
#include "frontend/provider.h"
#include "frontend/utils.h"

typedef struct {
  AWSLC_PROV_CTX *provctx;
  const AWSLC_PROV_MD *md;
  // AWS-LC's EVP_MD_CTX
  void *state;
  int fips_approved;
} AWSLC_PROV_MD_CTX;

static const OSSL_PARAM awslc_prov_digest_gettable[] = {
    OSSL_PARAM_size_t(OSSL_DIGEST_PARAM_BLOCK_SIZE, NULL),
    OSSL_PARAM_size_t(OSSL_DIGEST_PARAM_SIZE, NULL),
    OSSL_PARAM_int(OSSL_DIGEST_PARAM_XOF, NULL),
    OSSL_PARAM_int(OSSL_DIGEST_PARAM_ALGID_ABSENT, NULL),
    OSSL_PARAM_END};

static const OSSL_PARAM awslc_prov_digest_gettable_ctx[] = {
    OSSL_PARAM_int(OSSL_ALG_PARAM_FIPS_APPROVED_INDICATOR, NULL),
    OSSL_PARAM_END};

const OSSL_PARAM *awslc_prov_digest_gettable_params(void *provctx) {
  (void)provctx;
  return awslc_prov_digest_gettable;
}

const OSSL_PARAM *awslc_prov_digest_gettable_ctx_params(void *dctx,
                                                        void *provctx) {
  (void)dctx;
  (void)provctx;
  return awslc_prov_digest_gettable_ctx;
}

int awslc_prov_digest_get_params(OSSL_PARAM params[], size_t block_size,
                                 size_t digest_size, uint32_t flags) {
  // OSSL_FUNC_digest_get_params carries no provctx to raise through.
  return awslc_prov_param_set_size_t(NULL, params, OSSL_DIGEST_PARAM_BLOCK_SIZE,
                                     block_size) &&
         awslc_prov_param_set_size_t(NULL, params, OSSL_DIGEST_PARAM_SIZE,
                                     digest_size) &&
         awslc_prov_param_set_int(NULL, params, OSSL_DIGEST_PARAM_XOF,
                                  (flags & AWSLC_PROV_DIGEST_FLAG_XOF) != 0) &&
         awslc_prov_param_set_int(
             NULL, params, OSSL_DIGEST_PARAM_ALGID_ABSENT,
             (flags & AWSLC_PROV_DIGEST_FLAG_ALGID_ABSENT) != 0);
}

void *awslc_prov_md_newctx(void *provctx, const AWSLC_PROV_MD *md) {
  AWSLC_PROV_MD_CTX *ctx = NULL;
  AWSLC_PROV_CALL call;

  awslc_prov_call_begin(&call, provctx);
  ctx = awslc_prov_zalloc(sizeof(*ctx));
  if (ctx != NULL) {
    ctx->state = awslc_prov_be_md_new(md->evp_md());
    if (ctx->state == NULL) {
      awslc_prov_clear_free(ctx, sizeof(*ctx));
      ctx = NULL;
    }
  }
  if (!AWSLC_PROV_CALL_END(&call, ctx != NULL, md->name)) {
    return NULL;
  }
  ctx->provctx = (AWSLC_PROV_CTX *)provctx;
  ctx->md = md;
  ctx->fips_approved = awslc_prov_ctx_is_fips(ctx->provctx);
  return ctx;
}

void awslc_prov_md_freectx(void *dctx) {
  AWSLC_PROV_MD_CTX *ctx = (AWSLC_PROV_MD_CTX *)dctx;

  if (ctx == NULL) {
    return;
  }
  awslc_prov_be_md_free(ctx->state);
  awslc_prov_clear_free(ctx, sizeof(*ctx));
}

void *awslc_prov_md_dupctx(void *dctx) {
  const AWSLC_PROV_MD_CTX *ctx = (const AWSLC_PROV_MD_CTX *)dctx;
  AWSLC_PROV_MD_CTX *copy = NULL;
  AWSLC_PROV_CALL call;

  if (ctx == NULL) {
    return NULL;
  }
  awslc_prov_call_begin(&call, ctx->provctx);
  copy = awslc_prov_zalloc(sizeof(*copy));
  if (copy != NULL) {
    *copy = *ctx;
    copy->state = awslc_prov_be_md_dup(ctx->state);
  }
  if (!AWSLC_PROV_CALL_END(&call, copy != NULL && copy->state != NULL,
                           ctx->md->name)) {
    awslc_prov_md_freectx(copy);
    return NULL;
  }
  return copy;
}

void awslc_prov_md_copyctx(void *outctx, void *inctx) {
  AWSLC_PROV_MD_CTX *out = (AWSLC_PROV_MD_CTX *)outctx;
  const AWSLC_PROV_MD_CTX *in = (const AWSLC_PROV_MD_CTX *)inctx;
  AWSLC_PROV_CALL call;

  if (out == NULL || in == NULL) {
    return;
  }
  // This slot cannot report failure. EVP calls it only for two contexts of the
  // same digest, for which the copy cannot fail.
  awslc_prov_call_begin(&call, in->provctx);
  int ok = awslc_prov_be_md_copy(out->state, in->state);
  (void)AWSLC_PROV_CALL_END(&call, ok, in->md->name);
  out->fips_approved = in->fips_approved;
}

// The init params are forwarded signature-operation params, not a digest-scoped
// array. No digest can honor keys such as pad-mode or saltlen, so ignore them.
// ssl3-ms is the exception: it asks SHA-1 for the SSL 3.0 handshake hash, which
// AWS-LC lacks, and ignoring it would return a plain SHA-1 in its place.
int awslc_prov_md_init_op(void *dctx, const OSSL_PARAM params[]) {
  AWSLC_PROV_MD_CTX *ctx = (AWSLC_PROV_MD_CTX *)dctx;
  AWSLC_PROV_CALL call;

  if (ctx == NULL) {
    return 0;
  }
  if (OSSL_PARAM_locate_const(params, OSSL_DIGEST_PARAM_SSL3_MS) != NULL) {
    AWSLC_PROV_ERROR_RAISE(ctx->provctx, AWSLC_PROV_R_INVALID_PARAMETER,
                           OSSL_DIGEST_PARAM_SSL3_MS);
    return 0;
  }
  ctx->fips_approved = awslc_prov_ctx_is_fips(ctx->provctx);

  awslc_prov_call_begin(&call, ctx->provctx);
  int ok = awslc_prov_be_md_init(ctx->state);
  return AWSLC_PROV_CALL_END(&call, ok, ctx->md->name);
}

int awslc_prov_md_update_op(void *dctx, const unsigned char *in, size_t inl) {
  AWSLC_PROV_MD_CTX *ctx = (AWSLC_PROV_MD_CTX *)dctx;
  AWSLC_PROV_CALL call;

  if (ctx == NULL) {
    return 0;
  }
  if (in == NULL && inl != 0) {
    AWSLC_PROV_ERROR_RAISE(ctx->provctx, AWSLC_PROV_R_INVALID_PARAMETER,
                           ctx->md->name);
    return 0;
  }
  awslc_prov_call_begin(&call, ctx->provctx);
  int ok = awslc_prov_be_md_update(ctx->state, in, inl);
  return AWSLC_PROV_CALL_END(&call, ok, ctx->md->name);
}

int awslc_prov_md_final_op(void *dctx, unsigned char *out, size_t *outl,
                           size_t outsz) {
  AWSLC_PROV_MD_CTX *ctx = (AWSLC_PROV_MD_CTX *)dctx;
  size_t produced = 0;
  AWSLC_PROV_CALL call;

  if (ctx == NULL) {
    return 0;
  }
  if (out == NULL || outl == NULL) {
    AWSLC_PROV_ERROR_RAISE(ctx->provctx, AWSLC_PROV_R_INVALID_PARAMETER,
                           ctx->md->name);
    return 0;
  }
  awslc_prov_call_begin(&call, ctx->provctx);
  int ok = awslc_prov_be_md_final(ctx->state, out, &produced, outsz);
  if (!ok && produced > outsz) {
    (void)AWSLC_PROV_CALL_END(&call, 1, NULL);
    AWSLC_PROV_ERROR_RAISE(ctx->provctx, AWSLC_PROV_R_OUTPUT_BUFFER_TOO_SMALL,
                           ctx->md->name);
    return 0;
  }
  if (!AWSLC_PROV_CALL_END_CHECK_APPROVED(
          &call, ok, ctx->md->name, AWSLC_PROV_DIGEST_OPERATION_DESCRIPTION,
          &ctx->fips_approved)) {
    awslc_prov_cleanse(out, produced);
    return 0;
  }
  *outl = produced;
  return 1;
}

int awslc_prov_md_get_ctx_params(void *dctx, OSSL_PARAM params[]) {
  AWSLC_PROV_MD_CTX *ctx = (AWSLC_PROV_MD_CTX *)dctx;

  if (ctx == NULL) {
    return 0;
  }
  return awslc_prov_param_set_int(ctx->provctx, params,
                                  OSSL_ALG_PARAM_FIPS_APPROVED_INDICATOR,
                                  ctx->fips_approved);
}

int awslc_prov_md_get_params(OSSL_PARAM params[], const AWSLC_PROV_MD *md) {
  const void *evp_md = md->evp_md();

  return awslc_prov_digest_get_params(
      params, awslc_prov_be_md_block_size(evp_md),
      awslc_prov_be_md_digest_size(evp_md), md->flags);
}
