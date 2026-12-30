// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

#include <openssl/bytestring.h>
#include <openssl/digest.h>
#include <openssl/ec_key.h>
#include <openssl/evp.h>
#include <openssl/mem.h>
#include <openssl/nid.h>

#include <string.h>

#include "backend/utils.h"
#include "boundary.h"
#include "boundary/operations/ec.h"

typedef struct {
  // The key, shared by duplicates.
  EVP_PKEY *pkey;
  // Digest-sign/verify only: hashes the message and holds the EVP_PKEY_CTX.
  // NULL otherwise.
  EVP_MD_CTX *message_digest_ctx;
  // The operation over |pkey|, for plain sign/verify only. NULL otherwise.
  EVP_PKEY_CTX *pkey_ctx;
  AWSLC_PROV_ECDSA_OPERATION operation;
  // The input length plain sign/verify was told to expect without being told a
  // digest, or zero.
  size_t digest_size;
} AWSLC_PROV_ECDSA;

// The signature algorithm each digest makes: RFC 5758 section 3.2, with SHA-1
// from RFC 3279 section 2.2.3 and SHA-3 from NIST's sigAlgs arc.
static const struct {
  int digest_nid;
  const char *oid;
} awslc_prov_ecdsa_algorithms[] = {
    {NID_sha1, "1.2.840.10045.4.1"},
    {NID_sha224, "1.2.840.10045.4.3.1"},
    {NID_sha256, "1.2.840.10045.4.3.2"},
    {NID_sha384, "1.2.840.10045.4.3.3"},
    {NID_sha512, "1.2.840.10045.4.3.4"},
    {NID_sha3_224, "2.16.840.1.101.3.4.3.9"},
    {NID_sha3_256, "2.16.840.1.101.3.4.3.10"},
    {NID_sha3_384, "2.16.840.1.101.3.4.3.11"},
    {NID_sha3_512, "2.16.840.1.101.3.4.3.12"},
};

static EVP_PKEY_CTX *awslc_prov_ecdsa_pkey_ctx(const AWSLC_PROV_ECDSA *sig) {
  return sig->message_digest_ctx != NULL
             ? EVP_MD_CTX_get_pkey_ctx(sig->message_digest_ctx)
             : sig->pkey_ctx;
}

static const EVP_MD *awslc_prov_ecdsa_md(const AWSLC_PROV_ECDSA *sig) {
  const EVP_MD *md = NULL;

  if (sig == NULL ||
      !EVP_PKEY_CTX_get_signature_md(awslc_prov_ecdsa_pkey_ctx(sig), &md)) {
    return NULL;
  }
  return md;
}

void awslc_prov_be_ecdsa_free(void *sig_ptr) {
  AWSLC_PROV_ECDSA *sig = (AWSLC_PROV_ECDSA *)sig_ptr;

  if (sig == NULL) {
    return;
  }
  EVP_MD_CTX_free(sig->message_digest_ctx);
  EVP_PKEY_CTX_free(sig->pkey_ctx);
  EVP_PKEY_free(sig->pkey);
  OPENSSL_free(sig);
}

int awslc_prov_be_ecdsa_operation_is_digest(
    AWSLC_PROV_ECDSA_OPERATION operation) {
  return operation == AWSLC_PROV_ECDSA_DIGEST_SIGN ||
         operation == AWSLC_PROV_ECDSA_DIGEST_VERIFY;
}

static int awslc_prov_ecdsa_init(AWSLC_PROV_ECDSA *sig, const EVP_MD *md) {
  if (awslc_prov_be_ecdsa_operation_is_digest(sig->operation)) {
    sig->message_digest_ctx = EVP_MD_CTX_new();
    if (sig->message_digest_ctx == NULL) {
      return 0;
    }
    return sig->operation == AWSLC_PROV_ECDSA_DIGEST_SIGN
               ? EVP_DigestSignInit(sig->message_digest_ctx, NULL, md, NULL,
                                    sig->pkey)
               : EVP_DigestVerifyInit(sig->message_digest_ctx, NULL, md, NULL,
                                      sig->pkey);
  }
  sig->pkey_ctx = EVP_PKEY_CTX_new(sig->pkey, NULL);
  return sig->pkey_ctx != NULL && (sig->operation == AWSLC_PROV_ECDSA_SIGN
                                       ? EVP_PKEY_sign_init(sig->pkey_ctx)
                                       : EVP_PKEY_verify_init(sig->pkey_ctx));
}

void *awslc_prov_be_ecdsa_new(void *ec, AWSLC_PROV_ECDSA_OPERATION operation,
                              const char *digest) {
  AWSLC_PROV_ECDSA *sig = NULL;
  const EVP_MD *md = NULL;

  if (ec == NULL ||
      (digest != NULL && (md = awslc_prov_digest_md(digest)) == NULL)) {
    return NULL;
  }
  sig = OPENSSL_zalloc(sizeof(*sig));
  if (sig == NULL) {
    return NULL;
  }
  sig->operation = operation;
  sig->pkey = EVP_PKEY_new();
  if (sig->pkey == NULL || !EVP_PKEY_set1_EC_KEY(sig->pkey, (EC_KEY *)ec) ||
      !awslc_prov_ecdsa_init(sig, md)) {
    awslc_prov_be_ecdsa_free(sig);
    return NULL;
  }
  return sig;
}

void *awslc_prov_be_ecdsa_dup(const void *sig_ptr) {
  const AWSLC_PROV_ECDSA *sig = (const AWSLC_PROV_ECDSA *)sig_ptr;
  AWSLC_PROV_ECDSA *copy = NULL;
  int ok = 0;

  if (sig == NULL || (copy = OPENSSL_zalloc(sizeof(*copy))) == NULL) {
    return NULL;
  }
  copy->operation = sig->operation;
  copy->digest_size = sig->digest_size;
  if (EVP_PKEY_up_ref(sig->pkey)) {
    copy->pkey = sig->pkey;
    if (sig->message_digest_ctx != NULL) {
      copy->message_digest_ctx = EVP_MD_CTX_new();
      ok =
          copy->message_digest_ctx != NULL &&
          EVP_MD_CTX_copy_ex(copy->message_digest_ctx, sig->message_digest_ctx);
    } else {
      copy->pkey_ctx = EVP_PKEY_CTX_dup(sig->pkey_ctx);
      ok = copy->pkey_ctx != NULL;
    }
  }
  if (!ok) {
    awslc_prov_be_ecdsa_free(copy);
    return NULL;
  }
  return copy;
}

int awslc_prov_be_ecdsa_set_digest(void *sig_ptr, const char *digest) {
  AWSLC_PROV_ECDSA *sig = (AWSLC_PROV_ECDSA *)sig_ptr;
  const EVP_MD *md = awslc_prov_digest_md(digest);

  return sig != NULL && sig->pkey_ctx != NULL && md != NULL &&
         EVP_PKEY_CTX_set_signature_md(sig->pkey_ctx, md);
}

int awslc_prov_be_ecdsa_set_digest_size(void *sig_ptr, size_t size) {
  AWSLC_PROV_ECDSA *sig = (AWSLC_PROV_ECDSA *)sig_ptr;

  if (sig == NULL) {
    return 0;
  }
  if (awslc_prov_ecdsa_md(sig) != NULL) {
    return size == awslc_prov_be_ecdsa_digest_size(sig);
  }
  sig->digest_size = size;
  return 1;
}

const char *awslc_prov_be_ecdsa_digest(const void *sig) {
  return awslc_prov_digest_md_name(
      awslc_prov_ecdsa_md((const AWSLC_PROV_ECDSA *)sig));
}

size_t awslc_prov_be_ecdsa_digest_size(const void *sig_ptr) {
  const AWSLC_PROV_ECDSA *sig = (const AWSLC_PROV_ECDSA *)sig_ptr;
  const EVP_MD *md = awslc_prov_ecdsa_md(sig);

  if (md != NULL) {
    return EVP_MD_size(md);
  }
  return sig == NULL ? 0 : sig->digest_size;
}

AWSLC_PROV_ECDSA_OPERATION awslc_prov_be_ecdsa_operation(const void *sig) {
  return ((const AWSLC_PROV_ECDSA *)sig)->operation;
}

// RFC 5758 section 3.2 leaves the parameters out:
//
//   AlgorithmIdentifier ::= SEQUENCE { algorithm OBJECT IDENTIFIER }
int awslc_prov_be_ecdsa_algorithm_id(
    const void *sig, unsigned char out[AWSLC_PROV_ECDSA_MAX_ALGORITHM_ID_LEN],
    size_t *out_len) {
  const EVP_MD *md = awslc_prov_ecdsa_md((const AWSLC_PROV_ECDSA *)sig);
  const char *oid = NULL;
  CBB cbb, algorithm, object;

  for (size_t i = 0;
       md != NULL && i < AWSLC_PROV_COUNT(awslc_prov_ecdsa_algorithms); i++) {
    if (awslc_prov_ecdsa_algorithms[i].digest_nid == EVP_MD_type(md)) {
      oid = awslc_prov_ecdsa_algorithms[i].oid;
    }
  }
  if (oid == NULL ||
      !CBB_init_fixed(&cbb, out, AWSLC_PROV_ECDSA_MAX_ALGORITHM_ID_LEN)) {
    return 0;
  }
  if (!CBB_add_asn1(&cbb, &algorithm, CBS_ASN1_SEQUENCE) ||
      !CBB_add_asn1(&algorithm, &object, CBS_ASN1_OBJECT) ||
      !CBB_add_asn1_oid_from_text(&object, oid, strlen(oid)) ||
      !CBB_finish(&cbb, NULL, out_len)) {
    CBB_cleanup(&cbb);
    return 0;
  }
  return 1;
}

int awslc_prov_be_ecdsa_update(void *sig_ptr, const unsigned char *data,
                               size_t len) {
  AWSLC_PROV_ECDSA *sig = (AWSLC_PROV_ECDSA *)sig_ptr;

  if (sig == NULL || sig->message_digest_ctx == NULL) {
    return 0;
  }
  return sig->operation == AWSLC_PROV_ECDSA_DIGEST_SIGN
             ? EVP_DigestSignUpdate(sig->message_digest_ctx, data, len)
             : EVP_DigestVerifyUpdate(sig->message_digest_ctx, data, len);
}

int awslc_prov_be_ecdsa_sign_final(
    void *sig_ptr, unsigned char out[AWSLC_PROV_ECDSA_MAX_SIGNATURE_LEN],
    size_t *out_len) {
  AWSLC_PROV_ECDSA *sig = (AWSLC_PROV_ECDSA *)sig_ptr;

  *out_len = AWSLC_PROV_ECDSA_MAX_SIGNATURE_LEN;
  return sig != NULL && sig->operation == AWSLC_PROV_ECDSA_DIGEST_SIGN &&
         EVP_DigestSignFinal(sig->message_digest_ctx, out, out_len);
}

int awslc_prov_be_ecdsa_verify_final(void *sig_ptr, const unsigned char *in,
                                     size_t in_len) {
  AWSLC_PROV_ECDSA *sig = (AWSLC_PROV_ECDSA *)sig_ptr;

  return sig != NULL && sig->operation == AWSLC_PROV_ECDSA_DIGEST_VERIFY &&
         EVP_DigestVerifyFinal(sig->message_digest_ctx, in, in_len) == 1;
}

int awslc_prov_be_ecdsa_sign(
    void *sig_ptr, unsigned char out[AWSLC_PROV_ECDSA_MAX_SIGNATURE_LEN],
    size_t *out_len, const unsigned char *tbs, size_t tbs_len) {
  AWSLC_PROV_ECDSA *sig = (AWSLC_PROV_ECDSA *)sig_ptr;

  *out_len = AWSLC_PROV_ECDSA_MAX_SIGNATURE_LEN;
  return sig != NULL && sig->operation == AWSLC_PROV_ECDSA_SIGN &&
         EVP_PKEY_sign(sig->pkey_ctx, out, out_len, tbs, tbs_len);
}

int awslc_prov_be_ecdsa_verify(void *sig_ptr, const unsigned char *in,
                               size_t in_len, const unsigned char *tbs,
                               size_t tbs_len) {
  AWSLC_PROV_ECDSA *sig = (AWSLC_PROV_ECDSA *)sig_ptr;

  return sig != NULL && sig->operation == AWSLC_PROV_ECDSA_VERIFY &&
         EVP_PKEY_verify(sig->pkey_ctx, in, in_len, tbs, tbs_len) == 1;
}
