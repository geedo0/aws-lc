// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

// Front side: the SHA-3 digest rows, each over the generic EVP_MD slots.

#include "boundary/operations/sha3.h"
#include "frontend/operations/digests/digests.h"

// SHA3-224

static const AWSLC_PROV_MD awslc_prov_sha3_224 = {
    .name = "SHA3-224",
    .evp_md = awslc_prov_be_sha3_224_evp_md,
    .flags = AWSLC_PROV_DIGEST_FLAG_ALGID_ABSENT,
};

AWSLC_PROV_DECLARE_MD_SLOTS(sha3_224);

static void *awslc_prov_sha3_224_newctx(void *provctx) {
  return awslc_prov_md_newctx(provctx, &awslc_prov_sha3_224);
}

static int awslc_prov_sha3_224_get_params(OSSL_PARAM params[]) {
  return awslc_prov_md_get_params(params, &awslc_prov_sha3_224);
}

AWSLC_PROV_MD_DISPATCH_TABLE(sha3_224);

// SHA3-256

static const AWSLC_PROV_MD awslc_prov_sha3_256 = {
    .name = "SHA3-256",
    .evp_md = awslc_prov_be_sha3_256_evp_md,
    .flags = AWSLC_PROV_DIGEST_FLAG_ALGID_ABSENT,
};

AWSLC_PROV_DECLARE_MD_SLOTS(sha3_256);

static void *awslc_prov_sha3_256_newctx(void *provctx) {
  return awslc_prov_md_newctx(provctx, &awslc_prov_sha3_256);
}

static int awslc_prov_sha3_256_get_params(OSSL_PARAM params[]) {
  return awslc_prov_md_get_params(params, &awslc_prov_sha3_256);
}

AWSLC_PROV_MD_DISPATCH_TABLE(sha3_256);

// SHA3-384

static const AWSLC_PROV_MD awslc_prov_sha3_384 = {
    .name = "SHA3-384",
    .evp_md = awslc_prov_be_sha3_384_evp_md,
    .flags = AWSLC_PROV_DIGEST_FLAG_ALGID_ABSENT,
};

AWSLC_PROV_DECLARE_MD_SLOTS(sha3_384);

static void *awslc_prov_sha3_384_newctx(void *provctx) {
  return awslc_prov_md_newctx(provctx, &awslc_prov_sha3_384);
}

static int awslc_prov_sha3_384_get_params(OSSL_PARAM params[]) {
  return awslc_prov_md_get_params(params, &awslc_prov_sha3_384);
}

AWSLC_PROV_MD_DISPATCH_TABLE(sha3_384);

// SHA3-512

static const AWSLC_PROV_MD awslc_prov_sha3_512 = {
    .name = "SHA3-512",
    .evp_md = awslc_prov_be_sha3_512_evp_md,
    .flags = AWSLC_PROV_DIGEST_FLAG_ALGID_ABSENT,
};

AWSLC_PROV_DECLARE_MD_SLOTS(sha3_512);

static void *awslc_prov_sha3_512_newctx(void *provctx) {
  return awslc_prov_md_newctx(provctx, &awslc_prov_sha3_512);
}

static int awslc_prov_sha3_512_get_params(OSSL_PARAM params[]) {
  return awslc_prov_md_get_params(params, &awslc_prov_sha3_512);
}

AWSLC_PROV_MD_DISPATCH_TABLE(sha3_512);
