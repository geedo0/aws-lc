// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

#ifndef AWSLC_PROVIDER_BOUNDARY_OPERATIONS_TLS1_PRF_H
#define AWSLC_PROVIDER_BOUNDARY_OPERATIONS_TLS1_PRF_H

#include <stddef.h>

#if defined(__cplusplus)
extern "C" {
#endif

// The TLS 1.2 PRF over |digest|, or the TLS 1.0 and 1.1 PRF when |digest| is
// MD5-SHA1. |digest| is any name awslc_prov_digest_canonical_name accepts.
// |seed| starts with the label.
int awslc_prov_be_tls1_prf(const char *digest, const unsigned char *secret,
                           size_t secret_len, const unsigned char *seed,
                           size_t seed_len, unsigned char *out, size_t out_len);

#if defined(__cplusplus)
}  // extern "C"
#endif

#endif  // AWSLC_PROVIDER_BOUNDARY_OPERATIONS_TLS1_PRF_H
