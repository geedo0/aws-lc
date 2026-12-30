// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

#include <openssl/digest.h>

#include "boundary/operations/sha3.h"

const void *awslc_prov_be_sha3_224_evp_md(void) { return EVP_sha3_224(); }

const void *awslc_prov_be_sha3_256_evp_md(void) { return EVP_sha3_256(); }

const void *awslc_prov_be_sha3_384_evp_md(void) { return EVP_sha3_384(); }

const void *awslc_prov_be_sha3_512_evp_md(void) { return EVP_sha3_512(); }
