// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

#include <openssl/digest.h>

#include "boundary/operations/md5.h"

const void *awslc_prov_be_md5_evp_md(void) { return EVP_md5(); }
