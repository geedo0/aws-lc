// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

#ifndef AWSLC_PROVIDER_BOUNDARY_OPERATIONS_MD5_H
#define AWSLC_PROVIDER_BOUNDARY_OPERATIONS_MD5_H

#include "boundary/digests.h"

#if defined(__cplusplus)
extern "C" {
#endif

// MD5, from backend/operations/digests/md5.c.
AWSLC_PROV_DECLARE_MD_BACKEND(md5);

#if defined(__cplusplus)
}  // extern "C"
#endif

#endif  // AWSLC_PROVIDER_BOUNDARY_OPERATIONS_MD5_H
