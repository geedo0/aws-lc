// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

#ifndef AWSLC_PROVIDER_BOUNDARY_DIGESTS_H
#define AWSLC_PROVIDER_BOUNDARY_DIGESTS_H

// The shapes of the digest entry points the back side implements.
//
// This header crosses the boundary, so it obeys the rule ../boundary.h states:
// plain C types only. Read that file first; it documents the whole arrangement.
//
// There are two shapes, one per AWS-LC interface a family is backed by:
//
//   per algorithm   AWS-LC's SHA256_* style functions. One set of entry points
//                   per algorithm, from AWSLC_PROV_DECLARE_DIGEST_BACKEND.
//   EVP_MD          One set for every fixed-length AWS-LC EVP_MD,
//                   awslc_prov_be_md_*. A family supplies only the EVP_MD,
//                   through a getter from AWSLC_PROV_DECLARE_MD_BACKEND.
//
// The per-algorithm set is what lets the front side's slots be thin:
//
//   ctx_size()               bytes the caller must allocate for the context
//   digest_size()            the digest length
//   block_size()             the input block length
//   init(ctx)                initialize a caller-allocated context
//   update(ctx, data, len)   absorb input
//   final(ctx, out, size)    write the digest, rejecting an undersized |out|
//   copy(dst, src)           duplicate context state
//
// Returning 1 on success and 0 on failure, per ../boundary.h.

#include <stddef.h>

#if defined(__cplusplus)
extern "C" {
#endif

// Declarations only. Backend implementations remain ordinary C so their AWS-LC
// types, constants, and function bindings stay visible to review.
#define AWSLC_PROV_DECLARE_DIGEST_BACKEND(algorithm)               \
  size_t awslc_prov_##algorithm##_ctx_size(void);                  \
  size_t awslc_prov_##algorithm##_digest_size(void);               \
  size_t awslc_prov_##algorithm##_block_size(void);                \
  int awslc_prov_##algorithm##_init(void *ctx);                    \
  int awslc_prov_##algorithm##_update(void *ctx, const void *data, \
                                      size_t len);                 \
  int awslc_prov_##algorithm##_final(void *ctx, unsigned char *out, \
                                     size_t out_size);             \
  int awslc_prov_##algorithm##_copy(void *dst, const void *src)

// |md| is an AWS-LC const EVP_MD *, and a context is an AWS-LC EVP_MD_CTX.
#define AWSLC_PROV_DECLARE_MD_BACKEND(algorithm) \
  const void *awslc_prov_be_##algorithm##_evp_md(void)

size_t awslc_prov_be_md_digest_size(const void *md);
size_t awslc_prov_be_md_block_size(const void *md);

// A new context over |md|, ready for input.
void *awslc_prov_be_md_new(const void *md);
void awslc_prov_be_md_free(void *ctx);
void *awslc_prov_be_md_dup(const void *ctx);
// Cannot fail when |dst| and |src| are over the same EVP_MD.
int awslc_prov_be_md_copy(void *dst, const void *src);

// Discards any input and starts over.
int awslc_prov_be_md_init(void *ctx);
int awslc_prov_be_md_update(void *ctx, const void *data, size_t len);
// Sets |*out_len| to the digest size, and fails before running AWS-LC when
// |out_size| is short of it.
int awslc_prov_be_md_final(void *ctx, unsigned char *out, size_t *out_len,
                           size_t out_size);

#if defined(__cplusplus)
}  // extern "C"
#endif

#endif  // AWSLC_PROVIDER_BOUNDARY_DIGESTS_H
