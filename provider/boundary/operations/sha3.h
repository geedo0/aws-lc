// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

#ifndef AWSLC_PROVIDER_BOUNDARY_OPERATIONS_SHA3_H
#define AWSLC_PROVIDER_BOUNDARY_OPERATIONS_SHA3_H

#include "boundary/digests.h"

#if defined(__cplusplus)
extern "C" {
#endif

// SHA-3, from backend/operations/digests/sha3.c.
AWSLC_PROV_DECLARE_MD_BACKEND(sha3_224);
AWSLC_PROV_DECLARE_MD_BACKEND(sha3_256);
AWSLC_PROV_DECLARE_MD_BACKEND(sha3_384);
AWSLC_PROV_DECLARE_MD_BACKEND(sha3_512);

#if defined(__cplusplus)
}  // extern "C"
#endif

#endif  // AWSLC_PROVIDER_BOUNDARY_OPERATIONS_SHA3_H
