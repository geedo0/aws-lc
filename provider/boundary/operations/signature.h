// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

#ifndef AWSLC_PROVIDER_BOUNDARY_OPERATIONS_SIGNATURE_H
#define AWSLC_PROVIDER_BOUNDARY_OPERATIONS_SIGNATURE_H

// A signature operation over an RSA or EC key, which AWS-LC runs alike through
// an EVP_PKEY. Each family makes its own, in boundary/operations/rsa.h and
// ec.h, and sets what only it has. Every other call is here.

#include <stddef.h>

#if defined(__cplusplus)
extern "C" {
#endif

typedef enum {
  // Over a digest the caller made, or over raw input when no digest is set.
  AWSLC_PROV_SIGNATURE_SIGN = 0,
  AWSLC_PROV_SIGNATURE_VERIFY,
  AWSLC_PROV_SIGNATURE_VERIFY_RECOVER,
  // Hash-then-sign through AWS-LC's EVP_DigestSign* and EVP_DigestVerify*, the
  // only RSA and ECDSA entry points that credit the FIPS service indicator.
  AWSLC_PROV_SIGNATURE_DIGEST_SIGN,
  AWSLC_PROV_SIGNATURE_DIGEST_VERIFY,
} AWSLC_PROV_SIGNATURE_OPERATION;

// Whether |operation| is DIGEST_SIGN or DIGEST_VERIFY.
int awslc_prov_be_signature_operation_is_digest(
    AWSLC_PROV_SIGNATURE_OPERATION operation);

void *awslc_prov_be_signature_dup(const void *sig);
void awslc_prov_be_signature_free(void *sig);

// |sig| must be non-NULL.
AWSLC_PROV_SIGNATURE_OPERATION awslc_prov_be_signature_operation(
    const void *sig);
// The digest's OpenSSL canonical name, or NULL when there is none.
const char *awslc_prov_be_signature_digest(const void *sig);

// For the digest operations. A NULL |out| sets |*out_len| to the most a
// signature takes.
int awslc_prov_be_signature_update(void *sig, const unsigned char *data,
                                   size_t len);
int awslc_prov_be_signature_sign_final(void *sig, unsigned char *out,
                                       size_t *out_len, size_t out_size);
int awslc_prov_be_signature_verify_final(void *sig, const unsigned char *in,
                                         size_t in_len);

// For the others. A NULL |out| sets |*out_len| to the most the output takes.
int awslc_prov_be_signature_sign(void *sig, unsigned char *out, size_t *out_len,
                                 size_t out_size, const unsigned char *tbs,
                                 size_t tbs_len);
int awslc_prov_be_signature_verify(void *sig, const unsigned char *in,
                                   size_t in_len, const unsigned char *tbs,
                                   size_t tbs_len);
int awslc_prov_be_signature_verify_recover(void *sig, unsigned char *out,
                                           size_t *out_len, size_t out_size,
                                           const unsigned char *in,
                                           size_t in_len);

#if defined(__cplusplus)
}  // extern "C"
#endif

#endif  // AWSLC_PROVIDER_BOUNDARY_OPERATIONS_SIGNATURE_H
