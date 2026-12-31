// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

#include <openssl/core_names.h>
#include <openssl/params.h>

#include <stdatomic.h>
#include <string.h>

#include "boundary.h"
#include "boundary/operations/signature.h"
#include "boundary/utils.h"
#include "frontend/operations/signature/signature.h"
#include "frontend/provider.h"
#include "frontend/utils.h"

// Contexts sharing a verdict may run on different threads.
struct awslc_prov_signature_verdict_st {
  atomic_int refs;
  atomic_int approved;
};

static AWSLC_PROV_SIGNATURE_VERDICT *awslc_prov_signature_verdict_new(
    int approved) {
  AWSLC_PROV_SIGNATURE_VERDICT *verdict = awslc_prov_zalloc(sizeof(*verdict));

  if (verdict != NULL) {
    atomic_init(&verdict->refs, 1);
    atomic_init(&verdict->approved, approved);
  }
  return verdict;
}

static void awslc_prov_signature_verdict_free(
    AWSLC_PROV_SIGNATURE_VERDICT *verdict) {
  if (verdict != NULL && atomic_fetch_sub(&verdict->refs, 1) == 1) {
    awslc_prov_clear_free(verdict, sizeof(*verdict));
  }
}

int awslc_prov_signature_approved(const AWSLC_PROV_SIGNATURE_CTX *ctx) {
  return ctx->verdict != NULL && atomic_load(&ctx->verdict->approved);
}

void awslc_prov_signature_record(AWSLC_PROV_SIGNATURE_CTX *ctx, int approved) {
  if (!approved) {
    atomic_store(&ctx->verdict->approved, 0);
  }
}

void *awslc_prov_signature_newctx(void *provctx, const char *name,
                                  size_t size) {
  AWSLC_PROV_SIGNATURE_CTX *ctx = NULL;
  AWSLC_PROV_CALL call;

  awslc_prov_call_begin(&call, provctx);
  ctx = awslc_prov_zalloc(size);
  if (!AWSLC_PROV_CALL_END(&call, ctx != NULL, name)) {
    return NULL;
  }
  ctx->provctx = (AWSLC_PROV_CTX *)provctx;
  ctx->name = name;
  ctx->size = size;
  return ctx;
}

void awslc_prov_signature_freectx(void *vctx) {
  AWSLC_PROV_SIGNATURE_CTX *ctx = (AWSLC_PROV_SIGNATURE_CTX *)vctx;

  if (ctx == NULL) {
    return;
  }
  awslc_prov_be_signature_free(ctx->sig);
  awslc_prov_signature_verdict_free(ctx->verdict);
  awslc_prov_clear_free(ctx, ctx->size);
}

void *awslc_prov_signature_dupctx(void *vctx) {
  const AWSLC_PROV_SIGNATURE_CTX *ctx = (const AWSLC_PROV_SIGNATURE_CTX *)vctx;
  AWSLC_PROV_SIGNATURE_CTX *copy = NULL;
  AWSLC_PROV_CALL call;

  if (ctx == NULL) {
    return NULL;
  }
  copy = awslc_prov_signature_newctx(ctx->provctx, ctx->name, ctx->size);
  if (copy == NULL) {
    return NULL;
  }
  memcpy(copy, ctx, ctx->size);
  if (copy->verdict != NULL) {
    atomic_fetch_add(&copy->verdict->refs, 1);
  }
  awslc_prov_call_begin(&call, ctx->provctx);
  copy->sig = awslc_prov_be_signature_dup(ctx->sig);
  const int ok = ctx->sig == NULL || copy->sig != NULL;
  if (!AWSLC_PROV_CALL_END(&call, ok, ctx->name)) {
    awslc_prov_signature_freectx(copy);
    return NULL;
  }
  return copy;
}

int awslc_prov_signature_ready(const AWSLC_PROV_SIGNATURE_CTX *ctx) {
  if (ctx == NULL) {
    return 0;
  }
  if (ctx->sig == NULL) {
    AWSLC_PROV_ERROR_RAISE(ctx->provctx, AWSLC_PROV_R_INVALID_PARAMETER,
                           ctx->name);
    return 0;
  }
  return 1;
}

const char *awslc_prov_signature_fixed_digest(
    const AWSLC_PROV_SIGNATURE_CTX *ctx) {
  return ctx->sig != NULL && awslc_prov_be_signature_operation_is_digest(
                                 awslc_prov_be_signature_operation(ctx->sig))
             ? awslc_prov_be_signature_digest(ctx->sig)
             : NULL;
}

int awslc_prov_signature_init_digest(const AWSLC_PROV_SIGNATURE_CTX *ctx,
                                     AWSLC_PROV_SIGNATURE_OPERATION operation,
                                     const char *mdname,
                                     const OSSL_PARAM params[],
                                     const char **digest) {
  *digest = NULL;
  if (mdname != NULL) {
    *digest = awslc_prov_digest_canonical_name(mdname);
    if (*digest == NULL) {
      AWSLC_PROV_ERROR_RAISE(ctx->provctx, AWSLC_PROV_R_INVALID_PARAMETER,
                             OSSL_SIGNATURE_PARAM_DIGEST);
      return 0;
    }
    return 1;
  }
  return !awslc_prov_be_signature_operation_is_digest(operation) ||
         awslc_prov_param_get_digest(
             ctx->provctx,
             OSSL_PARAM_locate_const(params, OSSL_SIGNATURE_PARAM_DIGEST),
             digest);
}

int awslc_prov_signature_read_digest(const AWSLC_PROV_CTX *provctx,
                                     const OSSL_PARAM params[],
                                     const char *fixed_digest,
                                     const char **digest) {
  *digest = NULL;
  if (!awslc_prov_param_get_digest(
          provctx, OSSL_PARAM_locate_const(params, OSSL_SIGNATURE_PARAM_DIGEST),
          digest)) {
    return 0;
  }
  if (*digest != NULL && fixed_digest != NULL) {
    if (strcmp(*digest, fixed_digest) != 0) {
      AWSLC_PROV_ERROR_RAISE(provctx, AWSLC_PROV_R_INVALID_PARAMETER,
                             OSSL_SIGNATURE_PARAM_DIGEST);
      return 0;
    }
    *digest = NULL;
  }
  return 1;
}

int awslc_prov_signature_replace(AWSLC_PROV_SIGNATURE_CTX *ctx,
                                 AWSLC_PROV_CALL *call, void *sig, int ok,
                                 const char *detail, int approved) {
  AWSLC_PROV_SIGNATURE_VERDICT *verdict =
      ok ? awslc_prov_signature_verdict_new(approved) : NULL;

  if (!AWSLC_PROV_CALL_END(call, verdict != NULL, detail)) {
    awslc_prov_be_signature_free(sig);
    return 0;
  }
  awslc_prov_be_signature_free(ctx->sig);
  ctx->sig = sig;
  awslc_prov_signature_verdict_free(ctx->verdict);
  ctx->verdict = verdict;
  return 1;
}

int awslc_prov_signature_verify(void *vctx, const unsigned char *sig,
                                size_t siglen, const unsigned char *tbs,
                                size_t tbslen) {
  AWSLC_PROV_SIGNATURE_CTX *ctx = (AWSLC_PROV_SIGNATURE_CTX *)vctx;
  AWSLC_PROV_CALL call;
  int approved = 1;

  if (!awslc_prov_signature_ready(ctx)) {
    return 0;
  }
  awslc_prov_call_begin(&call, ctx->provctx);
  int ok = awslc_prov_be_signature_verify(ctx->sig, sig, siglen, tbs, tbslen);
  ok = AWSLC_PROV_CALL_END_UNAPPROVED(
      &call, ok, ctx->name, AWSLC_PROV_VERIFY_OPERATION_DESCRIPTION, &approved);
  awslc_prov_signature_record(ctx, approved);
  return ok;
}

int awslc_prov_signature_digest_update(void *vctx, const unsigned char *data,
                                       size_t datalen) {
  const AWSLC_PROV_SIGNATURE_CTX *ctx = (const AWSLC_PROV_SIGNATURE_CTX *)vctx;
  AWSLC_PROV_CALL call;

  if (!awslc_prov_signature_ready(ctx)) {
    return 0;
  }
  if (datalen == 0) {
    return 1;
  }
  awslc_prov_call_begin(&call, ctx->provctx);
  const int ok = awslc_prov_be_signature_update(ctx->sig, data, datalen);
  return AWSLC_PROV_CALL_END(&call, ok, ctx->name);
}

int awslc_prov_signature_digest_verify_final(void *vctx,
                                             const unsigned char *sig,
                                             size_t siglen) {
  AWSLC_PROV_SIGNATURE_CTX *ctx = (AWSLC_PROV_SIGNATURE_CTX *)vctx;
  AWSLC_PROV_CALL call;
  int approved = 1;

  if (!awslc_prov_signature_ready(ctx)) {
    return 0;
  }
  awslc_prov_call_begin(&call, ctx->provctx);
  int ok = awslc_prov_be_signature_verify_final(ctx->sig, sig, siglen);
  ok = AWSLC_PROV_CALL_END_CHECK_APPROVED(
      &call, ok, ctx->name, AWSLC_PROV_VERIFY_OPERATION_DESCRIPTION, &approved);
  awslc_prov_signature_record(ctx, approved);
  return ok;
}
