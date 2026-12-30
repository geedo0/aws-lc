// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

#include <openssl/digest.h>

#include "boundary/operations/sha1.h"

const void *awslc_prov_be_sha1_evp_md(void) { return EVP_sha1(); }
