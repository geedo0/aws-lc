// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

// Front side: the SHA-1 digest row, over the generic EVP_MD slots.

#include "boundary/operations/sha1.h"
#include "frontend/operations/digests/digests.h"

static const AWSLC_PROV_MD awslc_prov_sha1 = {
    .name = "SHA1",
    .evp_md = awslc_prov_be_sha1_evp_md,
    .flags = AWSLC_PROV_DIGEST_FLAG_ALGID_ABSENT,
};

AWSLC_PROV_DECLARE_MD_SLOTS(sha1);

static void *awslc_prov_sha1_newctx(void *provctx) {
  return awslc_prov_md_newctx(provctx, &awslc_prov_sha1);
}

static int awslc_prov_sha1_get_params(OSSL_PARAM params[]) {
  return awslc_prov_md_get_params(params, &awslc_prov_sha1);
}

AWSLC_PROV_MD_DISPATCH_TABLE(sha1);
