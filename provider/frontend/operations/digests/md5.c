// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

// Front side: the MD5 digest row, over the generic EVP_MD slots.

#include "boundary/operations/md5.h"
#include "frontend/operations/digests/digests.h"

static const AWSLC_PROV_MD awslc_prov_md5 = {
    .name = "MD5",
    .evp_md = awslc_prov_be_md5_evp_md,
    .algid_absent = 0,
};

AWSLC_PROV_DECLARE_MD_SLOTS(md5);

static void *awslc_prov_md5_newctx(void *provctx) {
  return awslc_prov_md_newctx(provctx, &awslc_prov_md5);
}

static int awslc_prov_md5_get_params(OSSL_PARAM params[]) {
  return awslc_prov_md_get_params(params, &awslc_prov_md5);
}

AWSLC_PROV_MD_DISPATCH_TABLE(md5);
