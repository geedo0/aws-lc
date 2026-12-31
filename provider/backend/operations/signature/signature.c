// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

#include <openssl/digest.h>
#include <openssl/evp.h>
#include <openssl/mem.h>

#include "backend/operations/signature/signature.h"
#include "backend/utils.h"
#include "boundary/operations/signature.h"

EVP_PKEY_CTX *awslc_prov_signature_pkey_ctx(const AWSLC_PROV_SIGNATURE *sig) {
  return sig->message_digest_ctx != NULL
             ? EVP_MD_CTX_get_pkey_ctx(sig->message_digest_ctx)
             : sig->pkey_ctx;
}

const EVP_MD *awslc_prov_signature_md(const AWSLC_PROV_SIGNATURE *sig) {
  const EVP_MD *md = NULL;

  if (sig == NULL ||
      !EVP_PKEY_CTX_get_signature_md(awslc_prov_signature_pkey_ctx(sig), &md)) {
    return NULL;
  }
  return md;
}

int awslc_prov_signature_set_digest(AWSLC_PROV_SIGNATURE *sig,
                                    const char *digest) {
  const EVP_MD *md = awslc_prov_digest_md(digest);

  return sig != NULL && sig->pkey_ctx != NULL && md != NULL &&
         EVP_PKEY_CTX_set_signature_md(sig->pkey_ctx, md);
}

int awslc_prov_be_signature_operation_is_digest(
    AWSLC_PROV_SIGNATURE_OPERATION operation) {
  return operation == AWSLC_PROV_SIGNATURE_DIGEST_SIGN ||
         operation == AWSLC_PROV_SIGNATURE_DIGEST_VERIFY;
}

void awslc_prov_be_signature_free(void *sig_ptr) {
  AWSLC_PROV_SIGNATURE *sig = (AWSLC_PROV_SIGNATURE *)sig_ptr;

  if (sig == NULL) {
    return;
  }
  EVP_MD_CTX_free(sig->message_digest_ctx);
  EVP_PKEY_CTX_free(sig->pkey_ctx);
  EVP_PKEY_free(sig->pkey);
  OPENSSL_free(sig);
}

static int awslc_prov_signature_init(AWSLC_PROV_SIGNATURE *sig,
                                     const EVP_MD *md) {
  if (awslc_prov_be_signature_operation_is_digest(sig->operation)) {
    sig->message_digest_ctx = EVP_MD_CTX_new();
    if (sig->message_digest_ctx == NULL) {
      return 0;
    }
    return sig->operation == AWSLC_PROV_SIGNATURE_DIGEST_SIGN
               ? EVP_DigestSignInit(sig->message_digest_ctx, NULL, md, NULL,
                                    sig->pkey)
               : EVP_DigestVerifyInit(sig->message_digest_ctx, NULL, md, NULL,
                                      sig->pkey);
  }
  sig->pkey_ctx = EVP_PKEY_CTX_new(sig->pkey, NULL);
  if (sig->pkey_ctx == NULL) {
    return 0;
  }
  switch (sig->operation) {
    case AWSLC_PROV_SIGNATURE_SIGN:
      return EVP_PKEY_sign_init(sig->pkey_ctx);
    case AWSLC_PROV_SIGNATURE_VERIFY:
      return EVP_PKEY_verify_init(sig->pkey_ctx);
    case AWSLC_PROV_SIGNATURE_VERIFY_RECOVER:
      return EVP_PKEY_verify_recover_init(sig->pkey_ctx);
    default:
      return 0;
  }
}

AWSLC_PROV_SIGNATURE *awslc_prov_signature_new(
    EVP_PKEY *pkey, AWSLC_PROV_SIGNATURE_OPERATION operation,
    const char *digest) {
  AWSLC_PROV_SIGNATURE *sig = NULL;
  const EVP_MD *md = NULL;

  if (pkey == NULL ||
      (digest != NULL && (md = awslc_prov_digest_md(digest)) == NULL)) {
    return NULL;
  }
  sig = OPENSSL_zalloc(sizeof(*sig));
  if (sig == NULL) {
    return NULL;
  }
  EVP_PKEY_up_ref(pkey);
  sig->pkey = pkey;
  sig->operation = operation;
  if (!awslc_prov_signature_init(sig, md)) {
    awslc_prov_be_signature_free(sig);
    return NULL;
  }
  return sig;
}

void *awslc_prov_be_signature_dup(const void *sig_ptr) {
  const AWSLC_PROV_SIGNATURE *sig = (const AWSLC_PROV_SIGNATURE *)sig_ptr;
  AWSLC_PROV_SIGNATURE *copy = NULL;
  int ok = 0;

  if (sig == NULL || (copy = OPENSSL_zalloc(sizeof(*copy))) == NULL) {
    return NULL;
  }
  EVP_PKEY_up_ref(sig->pkey);
  copy->pkey = sig->pkey;
  copy->operation = sig->operation;
  copy->saltlen = sig->saltlen;
  copy->digest_size = sig->digest_size;
  if (sig->message_digest_ctx != NULL) {
    copy->message_digest_ctx = EVP_MD_CTX_new();
    ok = copy->message_digest_ctx != NULL &&
         EVP_MD_CTX_copy_ex(copy->message_digest_ctx, sig->message_digest_ctx);
  } else {
    copy->pkey_ctx = EVP_PKEY_CTX_dup(sig->pkey_ctx);
    ok = copy->pkey_ctx != NULL;
  }
  if (!ok) {
    awslc_prov_be_signature_free(copy);
    return NULL;
  }
  return copy;
}

AWSLC_PROV_SIGNATURE_OPERATION awslc_prov_be_signature_operation(
    const void *sig) {
  return ((const AWSLC_PROV_SIGNATURE *)sig)->operation;
}

const char *awslc_prov_be_signature_digest(const void *sig) {
  return awslc_prov_digest_md_name(
      awslc_prov_signature_md((const AWSLC_PROV_SIGNATURE *)sig));
}

int awslc_prov_be_signature_update(void *sig_ptr, const unsigned char *data,
                                   size_t len) {
  AWSLC_PROV_SIGNATURE *sig = (AWSLC_PROV_SIGNATURE *)sig_ptr;

  if (sig == NULL || sig->message_digest_ctx == NULL) {
    return 0;
  }
  return sig->operation == AWSLC_PROV_SIGNATURE_DIGEST_SIGN
             ? EVP_DigestSignUpdate(sig->message_digest_ctx, data, len)
             : EVP_DigestVerifyUpdate(sig->message_digest_ctx, data, len);
}

int awslc_prov_be_signature_sign_final(void *sig_ptr, unsigned char *out,
                                       size_t *out_len, size_t out_size) {
  AWSLC_PROV_SIGNATURE *sig = (AWSLC_PROV_SIGNATURE *)sig_ptr;
  size_t len = out_size;

  if (sig == NULL || out_len == NULL ||
      sig->operation != AWSLC_PROV_SIGNATURE_DIGEST_SIGN ||
      !EVP_DigestSignFinal(sig->message_digest_ctx, out, &len)) {
    return 0;
  }
  *out_len = len;
  return 1;
}

int awslc_prov_be_signature_verify_final(void *sig_ptr, const unsigned char *in,
                                         size_t in_len) {
  AWSLC_PROV_SIGNATURE *sig = (AWSLC_PROV_SIGNATURE *)sig_ptr;

  return sig != NULL && sig->operation == AWSLC_PROV_SIGNATURE_DIGEST_VERIFY &&
         EVP_DigestVerifyFinal(sig->message_digest_ctx, in, in_len) == 1;
}

int awslc_prov_be_signature_sign(void *sig_ptr, unsigned char *out,
                                 size_t *out_len, size_t out_size,
                                 const unsigned char *tbs, size_t tbs_len) {
  AWSLC_PROV_SIGNATURE *sig = (AWSLC_PROV_SIGNATURE *)sig_ptr;
  size_t len = out_size;

  if (sig == NULL || out_len == NULL ||
      sig->operation != AWSLC_PROV_SIGNATURE_SIGN ||
      !EVP_PKEY_sign(sig->pkey_ctx, out, &len, tbs, tbs_len)) {
    return 0;
  }
  *out_len = len;
  return 1;
}

int awslc_prov_be_signature_verify(void *sig_ptr, const unsigned char *in,
                                   size_t in_len, const unsigned char *tbs,
                                   size_t tbs_len) {
  AWSLC_PROV_SIGNATURE *sig = (AWSLC_PROV_SIGNATURE *)sig_ptr;

  return sig != NULL && sig->operation == AWSLC_PROV_SIGNATURE_VERIFY &&
         EVP_PKEY_verify(sig->pkey_ctx, in, in_len, tbs, tbs_len) == 1;
}

int awslc_prov_be_signature_verify_recover(void *sig_ptr, unsigned char *out,
                                           size_t *out_len, size_t out_size,
                                           const unsigned char *in,
                                           size_t in_len) {
  AWSLC_PROV_SIGNATURE *sig = (AWSLC_PROV_SIGNATURE *)sig_ptr;
  size_t len = out_size;

  if (sig == NULL || out_len == NULL ||
      sig->operation != AWSLC_PROV_SIGNATURE_VERIFY_RECOVER ||
      !EVP_PKEY_verify_recover(sig->pkey_ctx, out, &len, in, in_len)) {
    return 0;
  }
  *out_len = len;
  return 1;
}
