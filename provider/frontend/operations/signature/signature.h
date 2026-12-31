// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

#ifndef AWSLC_PROVIDER_FRONTEND_OPERATIONS_SIGNATURE_SIGNATURE_H
#define AWSLC_PROVIDER_FRONTEND_OPERATIONS_SIGNATURE_SIGNATURE_H

// The context of a signature over an RSA or EC key, which holds an object from
// boundary/operations/signature.h, and the slots that treat both alike.

#include <stddef.h>

#include <openssl/core.h>
#include <openssl/core_dispatch.h>

#include "boundary/operations/signature.h"
#include "frontend/provider.h"

#if defined(__cplusplus)
extern "C" {
#endif

// Whether every operation since the init was FIPS approved.
//
// libcrypto runs EVP_DigestSignFinal and EVP_DigestVerifyFinal on a duplicate
// it then frees, unless EVP_MD_CTX_FLAG_FINALISE is set. The caller's context
// reports that final's verdict only because dupctx shares this.
typedef struct awslc_prov_signature_verdict_st AWSLC_PROV_SIGNATURE_VERDICT;

// The first member of each family's context, which may add only plain values.
typedef struct {
  AWSLC_PROV_CTX *provctx;
  // The algorithm's canonical name.
  const char *name;
  // Of the family's whole context.
  size_t size;
  // An AWS-LC signature, which holds the key. NULL before the first init.
  void *sig;
  AWSLC_PROV_SIGNATURE_VERDICT *verdict;
} AWSLC_PROV_SIGNATURE_CTX;

// A context of |size| bytes for the algorithm |name|, zero past the first three
// members, or NULL.
void *awslc_prov_signature_newctx(void *provctx, const char *name, size_t size);

OSSL_FUNC_signature_freectx_fn awslc_prov_signature_freectx;
OSSL_FUNC_signature_dupctx_fn awslc_prov_signature_dupctx;
OSSL_FUNC_signature_verify_fn awslc_prov_signature_verify;
OSSL_FUNC_signature_digest_sign_update_fn awslc_prov_signature_digest_update;
OSSL_FUNC_signature_digest_verify_final_fn
    awslc_prov_signature_digest_verify_final;

// Whether |ctx| has been initialized. Raises when it has not.
int awslc_prov_signature_ready(const AWSLC_PROV_SIGNATURE_CTX *ctx);

// The canonical name of the digest |ctx|'s init fixed, as that of a digest
// operation does, or NULL when the digest may still be set.
const char *awslc_prov_signature_fixed_digest(
    const AWSLC_PROV_SIGNATURE_CTX *ctx);

// Reads the digest an init of |operation| names into |*digest| as its canonical
// name: |mdname|, or for a digest operation without one the digest in |params|.
// NULL when there is neither.
int awslc_prov_signature_init_digest(const AWSLC_PROV_SIGNATURE_CTX *ctx,
                                     AWSLC_PROV_SIGNATURE_OPERATION operation,
                                     const char *mdname,
                                     const OSSL_PARAM params[],
                                     const char **digest);

// Reads the digest |params| sets into |*digest| as its canonical name, or NULL
// when it sets none. A non-NULL |fixed_digest| is the only one it may name, and
// naming it sets nothing.
int awslc_prov_signature_read_digest(const AWSLC_PROV_CTX *provctx,
                                     const OSSL_PARAM params[],
                                     const char *fixed_digest,
                                     const char **digest);

// Ends |call|, which made |sig| for |ctx|. When |ok|, |sig| replaces the one
// |ctx| holds, with a verdict of its own that starts at |approved|. Otherwise
// this frees |sig|, raises naming |detail|, and leaves |ctx| as it was.
int awslc_prov_signature_replace(AWSLC_PROV_SIGNATURE_CTX *ctx,
                                 AWSLC_PROV_CALL *call, void *sig, int ok,
                                 const char *detail, int approved);

// |ctx|'s verdict, which reads as unapproved before the first init.
int awslc_prov_signature_approved(const AWSLC_PROV_SIGNATURE_CTX *ctx);

// Clears |ctx|'s verdict unless |approved|, a finishing call's own flag from
// AWSLC_PROV_CALL_END_*.
void awslc_prov_signature_record(AWSLC_PROV_SIGNATURE_CTX *ctx, int approved);

#if defined(__cplusplus)
}  // extern "C"
#endif

#endif  // AWSLC_PROVIDER_FRONTEND_OPERATIONS_SIGNATURE_SIGNATURE_H
