// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

#ifndef AWSLC_PROVIDER_BOUNDARY_OPERATIONS_SHA1_H
#define AWSLC_PROVIDER_BOUNDARY_OPERATIONS_SHA1_H

#include "boundary/digests.h"

#if defined(__cplusplus)
extern "C" {
#endif

// SHA-1, from backend/operations/digests/sha1.c.
AWSLC_PROV_DECLARE_MD_BACKEND(sha1);

#if defined(__cplusplus)
}  // extern "C"
#endif

#endif  // AWSLC_PROVIDER_BOUNDARY_OPERATIONS_SHA1_H
