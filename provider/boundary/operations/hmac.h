// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

#ifndef AWSLC_PROVIDER_BOUNDARY_OPERATIONS_HMAC_H
#define AWSLC_PROVIDER_BOUNDARY_OPERATIONS_HMAC_H

#include <stddef.h>

#if defined(__cplusplus)
extern "C" {
#endif

// HMAC, from backend/operations/macs/hmac.c. A context is an AWS-LC HMAC_CTX,
// and |digest| is a name from awslc_prov_digest_canonical_name.

void *awslc_prov_be_hmac_new(void);
void awslc_prov_be_hmac_free(void *ctx);
void *awslc_prov_be_hmac_dup(const void *ctx);

// Starts a MAC under |digest| and |key|. |key| must be non-NULL even when
// |key_len| is zero, which is the empty key.
int awslc_prov_be_hmac_init(void *ctx, const char *digest,
                            const unsigned char *key, size_t key_len);

// Starts a MAC under the digest and key |ctx| already has, or fails when it
// has none.
int awslc_prov_be_hmac_restart(void *ctx);

int awslc_prov_be_hmac_update(void *ctx, const unsigned char *data, size_t len);

// Fails before running AWS-LC when |out_size| is short, with |*out_len| set to
// the bytes required.
int awslc_prov_be_hmac_final(void *ctx, unsigned char *out, size_t *out_len,
                             size_t out_size);

// Computes the MAC of a TLS CBC record that was not encrypted then MACed: of
// the 13-byte |header| and the first |data_len| of the |record_len| bytes at
// |data|, which end in the record's own MAC and padding. |data_len| is secret,
// and the timing depends only on |record_len|. |out| holds the longest MAC.
int awslc_prov_be_hmac_tls_record(const char *digest, const unsigned char *key,
                                  size_t key_len, const unsigned char *header,
                                  const unsigned char *data, size_t data_len,
                                  size_t record_len, unsigned char *out,
                                  size_t *out_len);

// The length of the MAC |ctx| computes, or zero before its first init.
size_t awslc_prov_be_hmac_size(const void *ctx);

// |digest|'s input block length, or zero for a NULL |digest|.
size_t awslc_prov_be_hmac_block_size(const char *digest);

#if defined(__cplusplus)
}  // extern "C"
#endif

#endif  // AWSLC_PROVIDER_BOUNDARY_OPERATIONS_HMAC_H
