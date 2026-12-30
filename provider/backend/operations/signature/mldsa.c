// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

// Back side: ML-DSA signatures. AWS-LC takes a message through EVP_DigestSign
// and EVP_DigestVerify, and an externally computed mu through EVP_PKEY_sign and
// EVP_PKEY_verify. A 64-byte input is valid to both, so passing one as the
// other succeeds and gives a signature over the wrong thing.

#include <openssl/bytestring.h>
#include <openssl/evp.h>
#include <openssl/mem.h>
#include <openssl/obj.h>

#include <string.h>

#include "boundary/operations/mldsa.h"

static int awslc_prov_mldsa_set_context(
    EVP_PKEY_CTX *ctx, const AWSLC_PROV_MLDSA_MESSAGE *message) {
  return message->context_len == 0 ||
         EVP_PKEY_CTX_set1_signature_context_string(ctx, message->context,
                                                    message->context_len);
}

static int awslc_prov_mldsa_sign_mu(EVP_PKEY *pkey,
                                    const AWSLC_PROV_MLDSA_MESSAGE *message,
                                    unsigned char *sig, size_t *sig_len) {
  EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(pkey, NULL);
  const int ok = ctx != NULL && EVP_PKEY_sign_init(ctx) &&
                 awslc_prov_mldsa_set_context(ctx, message) &&
                 EVP_PKEY_sign(ctx, sig, sig_len, message->data, message->len);

  EVP_PKEY_CTX_free(ctx);
  return ok;
}

static int awslc_prov_mldsa_sign_message(
    EVP_PKEY *pkey, const AWSLC_PROV_MLDSA_MESSAGE *message, unsigned char *sig,
    size_t *sig_len) {
  EVP_MD_CTX *ctx = EVP_MD_CTX_new();
  EVP_PKEY_CTX *pctx = NULL;
  const int ok = ctx != NULL &&
                 EVP_DigestSignInit(ctx, &pctx, NULL, NULL, pkey) &&
                 awslc_prov_mldsa_set_context(pctx, message) &&
                 EVP_DigestSign(ctx, sig, sig_len, message->data, message->len);

  EVP_MD_CTX_free(ctx);
  return ok;
}

static int awslc_prov_mldsa_verify_mu(EVP_PKEY *pkey,
                                      const AWSLC_PROV_MLDSA_MESSAGE *message,
                                      const unsigned char *sig,
                                      size_t sig_len) {
  EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(pkey, NULL);
  const int ok =
      ctx != NULL && EVP_PKEY_verify_init(ctx) &&
      awslc_prov_mldsa_set_context(ctx, message) &&
      EVP_PKEY_verify(ctx, sig, sig_len, message->data, message->len);

  EVP_PKEY_CTX_free(ctx);
  return ok;
}

static int awslc_prov_mldsa_verify_message(
    EVP_PKEY *pkey, const AWSLC_PROV_MLDSA_MESSAGE *message,
    const unsigned char *sig, size_t sig_len) {
  EVP_MD_CTX *ctx = EVP_MD_CTX_new();
  EVP_PKEY_CTX *pctx = NULL;
  const int ok =
      ctx != NULL && EVP_DigestVerifyInit(ctx, &pctx, NULL, NULL, pkey) &&
      awslc_prov_mldsa_set_context(pctx, message) &&
      EVP_DigestVerify(ctx, sig, sig_len, message->data, message->len);

  EVP_MD_CTX_free(ctx);
  return ok;
}

int awslc_prov_be_mldsa_sign(const void *key,
                             const AWSLC_PROV_MLDSA_MESSAGE *message,
                             unsigned char *sig, size_t *sig_len,
                             size_t sig_size) {
  EVP_PKEY *pkey = (EVP_PKEY *)key;

  if (pkey == NULL || message == NULL || sig_len == NULL) {
    return 0;
  }
  // AWS-LC reads the output size from |*sig_len|.
  *sig_len = sig_size;
  return message->is_mu
             ? awslc_prov_mldsa_sign_mu(pkey, message, sig, sig_len)
             : awslc_prov_mldsa_sign_message(pkey, message, sig, sig_len);
}

int awslc_prov_be_mldsa_verify(const void *key,
                               const AWSLC_PROV_MLDSA_MESSAGE *message,
                               const unsigned char *sig, size_t sig_len) {
  EVP_PKEY *pkey = (EVP_PKEY *)key;

  if (pkey == NULL || message == NULL) {
    return 0;
  }
  return message->is_mu
             ? awslc_prov_mldsa_verify_mu(pkey, message, sig, sig_len)
             : awslc_prov_mldsa_verify_message(pkey, message, sig, sig_len);
}

int awslc_prov_be_mldsa_get_algorithm_id(const void *key, unsigned char *out,
                                         size_t out_size, size_t *out_len) {
  CBB cbb, algorithm;
  uint8_t *der = NULL;
  size_t der_len = 0;

  if (key == NULL || out_len == NULL || !CBB_init(&cbb, 0)) {
    return 0;
  }
  // The parameters are absent, not NULL, per RFC 9881 section 2.
  if (!CBB_add_asn1(&cbb, &algorithm, CBS_ASN1_SEQUENCE) ||
      !OBJ_nid2cbb(&algorithm,
                   EVP_PKEY_pqdsa_get_type((const EVP_PKEY *)key)) ||
      !CBB_finish(&cbb, &der, &der_len)) {
    CBB_cleanup(&cbb);
    return 0;
  }
  *out_len = der_len;
  const int ok = out == NULL || out_size >= der_len;
  if (out != NULL && ok) {
    memcpy(out, der, der_len);
  }
  OPENSSL_free(der);
  return ok;
}
