// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

#include <openssl/bytestring.h>
#include <openssl/digest.h>
#include <openssl/evp.h>
#include <openssl/nid.h>
#include <openssl/obj.h>
#include <openssl/rsa.h>

#include "backend/operations/rsa.h"
#include "backend/operations/signature/signature.h"
#include "backend/utils.h"
#include "boundary/operations/rsa.h"

static int awslc_prov_rsa_sig_is_verify(const AWSLC_PROV_SIGNATURE *sig) {
  return sig->operation == AWSLC_PROV_SIGNATURE_VERIFY ||
         sig->operation == AWSLC_PROV_SIGNATURE_DIGEST_VERIFY;
}

static int awslc_prov_rsa_sig_is_pss(const AWSLC_PROV_SIGNATURE *sig) {
  int padding = 0;

  return EVP_PKEY_CTX_get_rsa_padding(awslc_prov_signature_pkey_ctx(sig),
                                      &padding) &&
         padding == RSA_PKCS1_PSS_PADDING;
}

// The longest salt |md| leaves room for, which is what AWS-LC's
// RSA_PSS_SALTLEN_AUTO resolves to when signing. OpenSSL's MAX and
// AUTO_DIGEST_MAX need the number, which AWS-LC does not expose.
//
// RFC 8017 section 9.1.1 encodes into emLen = ceil((modBits - 1) / 8) bytes:
//
//   EM = maskedDB || H || 0xbc,  DB = PS || 0x01 || salt
//
// so the salt gets emLen - hLen - 2, the 2 being the 0x01 and 0xbc bytes.
static int awslc_prov_rsa_sig_max_saltlen(const AWSLC_PROV_SIGNATURE *sig,
                                          const EVP_MD *md) {
  int max = EVP_PKEY_size(sig->pkey) - (int)EVP_MD_size(md) - 2;

  // EVP_PKEY_size is ceil(modBits / 8). It exceeds emLen by one byte when
  // modBits - 1 is a multiple of 8, leaving the top byte only one bit.
  if (((EVP_PKEY_bits(sig->pkey) - 1) & 0x7) == 0) {
    max--;
  }
  return max;
}

// |sig->saltlen| in AWS-LC's terms, where only DIGEST and AUTO are special.
static int awslc_prov_rsa_sig_awslc_saltlen(const AWSLC_PROV_SIGNATURE *sig,
                                            const EVP_MD *md) {
  const int verify = awslc_prov_rsa_sig_is_verify(sig);

  switch (sig->saltlen) {
    case AWSLC_PROV_RSA_PSS_SALTLEN_DIGEST:
      return RSA_PSS_SALTLEN_DIGEST;
    case AWSLC_PROV_RSA_PSS_SALTLEN_AUTO:
      return RSA_PSS_SALTLEN_AUTO;
    case AWSLC_PROV_RSA_PSS_SALTLEN_MAX:
      return verify ? awslc_prov_rsa_sig_max_saltlen(sig, md)
                    : RSA_PSS_SALTLEN_AUTO;
    case AWSLC_PROV_RSA_PSS_SALTLEN_AUTO_DIGEST_MAX: {
      // OpenSSL's default. On verify it accepts any salt length, which AWS-LC
      // does not approve, so a default PSS verify reports unapproved on a FIPS
      // build where OpenSSL's FIPS provider approves it.
      if (verify) {
        return RSA_PSS_SALTLEN_AUTO;
      }
      const int max = awslc_prov_rsa_sig_max_saltlen(sig, md);
      return max < (int)EVP_MD_size(md) ? max : RSA_PSS_SALTLEN_DIGEST;
    }
    default:
      return sig->saltlen;
  }
}

// Resolves |sig->saltlen| against the current digest, which MAX and
// AUTO_DIGEST_MAX depend on, so it reruns whenever padding or digest change.
// With no digest yet it does nothing, and setting one resolves it.
static int awslc_prov_rsa_sig_apply_saltlen(AWSLC_PROV_SIGNATURE *sig) {
  const EVP_MD *md = NULL;

  if (!awslc_prov_rsa_sig_is_pss(sig)) {
    return 1;
  }
  if (!EVP_PKEY_CTX_get_signature_md(awslc_prov_signature_pkey_ctx(sig), &md)) {
    return 0;
  }
  return md == NULL || EVP_PKEY_CTX_set_rsa_pss_saltlen(
                           awslc_prov_signature_pkey_ctx(sig),
                           awslc_prov_rsa_sig_awslc_saltlen(sig, md));
}

static AWSLC_PROV_SIGNATURE *awslc_prov_rsa_sig_start(
    EVP_PKEY *pkey, AWSLC_PROV_SIGNATURE_OPERATION operation,
    const char *digest) {
  AWSLC_PROV_SIGNATURE *sig = awslc_prov_signature_new(pkey, operation, digest);
  int saltlen = 0;

  if (sig == NULL) {
    return NULL;
  }
  // AWS-LC starts a restricted key at its minimum salt length, and any other at
  // a special value, which is negative.
  sig->saltlen = AWSLC_PROV_RSA_PSS_SALTLEN_AUTO_DIGEST_MAX;
  if (awslc_prov_rsa_sig_is_pss(sig) &&
      EVP_PKEY_CTX_get_rsa_pss_saltlen(awslc_prov_signature_pkey_ctx(sig),
                                       &saltlen) &&
      saltlen >= 0) {
    sig->saltlen = saltlen;
  }
  if (!awslc_prov_rsa_sig_apply_saltlen(sig)) {
    awslc_prov_be_signature_free(sig);
    return NULL;
  }
  return sig;
}

void *awslc_prov_be_rsa_sig_new(void *rsa, int pss_key,
                                AWSLC_PROV_SIGNATURE_OPERATION operation,
                                const char *digest) {
  EVP_PKEY *pkey = awslc_prov_rsa_pkey_new((RSA *)rsa, pss_key);
  AWSLC_PROV_SIGNATURE *sig = awslc_prov_rsa_sig_start(pkey, operation, digest);

  EVP_PKEY_free(pkey);
  return sig;
}

void *awslc_prov_be_rsa_sig_renew(const void *sig,
                                  AWSLC_PROV_SIGNATURE_OPERATION operation,
                                  const char *digest) {
  return awslc_prov_rsa_sig_start(((const AWSLC_PROV_SIGNATURE *)sig)->pkey,
                                  operation, digest);
}

int awslc_prov_be_rsa_sig_set_padding(void *sig_ptr,
                                      AWSLC_PROV_RSA_PADDING padding) {
  AWSLC_PROV_SIGNATURE *sig = (AWSLC_PROV_SIGNATURE *)sig_ptr;
  int mode = 0;

  switch (padding) {
    case AWSLC_PROV_RSA_PADDING_PKCS1:
      mode = RSA_PKCS1_PADDING;
      break;
    case AWSLC_PROV_RSA_PADDING_NONE:
      mode = RSA_NO_PADDING;
      break;
    case AWSLC_PROV_RSA_PADDING_PSS:
      mode = RSA_PKCS1_PSS_PADDING;
      break;
    default:
      return 0;
  }
  return sig != NULL &&
         EVP_PKEY_CTX_set_rsa_padding(awslc_prov_signature_pkey_ctx(sig),
                                      mode) &&
         awslc_prov_rsa_sig_apply_saltlen(sig);
}

int awslc_prov_be_rsa_sig_set_digest(void *sig_ptr, const char *digest) {
  AWSLC_PROV_SIGNATURE *sig = (AWSLC_PROV_SIGNATURE *)sig_ptr;

  return awslc_prov_signature_set_digest(sig, digest) &&
         awslc_prov_rsa_sig_apply_saltlen(sig);
}

int awslc_prov_be_rsa_sig_set_mgf1_digest(void *sig_ptr, const char *digest) {
  AWSLC_PROV_SIGNATURE *sig = (AWSLC_PROV_SIGNATURE *)sig_ptr;
  const EVP_MD *md = awslc_prov_digest_md(digest);

  return sig != NULL && md != NULL &&
         EVP_PKEY_CTX_set_rsa_mgf1_md(awslc_prov_signature_pkey_ctx(sig), md);
}

int awslc_prov_be_rsa_sig_set_pss_saltlen(void *sig_ptr, int saltlen) {
  AWSLC_PROV_SIGNATURE *sig = (AWSLC_PROV_SIGNATURE *)sig_ptr;

  if (sig == NULL || saltlen < AWSLC_PROV_RSA_PSS_SALTLEN_AUTO_DIGEST_MAX) {
    return 0;
  }
  // Without PSS padding AWS-LC refuses any salt length; it raises the error.
  if (!awslc_prov_rsa_sig_is_pss(sig)) {
    return EVP_PKEY_CTX_set_rsa_pss_saltlen(awslc_prov_signature_pkey_ctx(sig),
                                            RSA_PSS_SALTLEN_DIGEST);
  }
  sig->saltlen = saltlen;
  return awslc_prov_rsa_sig_apply_saltlen(sig);
}

int awslc_prov_be_rsa_sig_padding(const void *sig_ptr) {
  const AWSLC_PROV_SIGNATURE *sig = (const AWSLC_PROV_SIGNATURE *)sig_ptr;
  int mode = 0;

  if (sig == NULL || !EVP_PKEY_CTX_get_rsa_padding(
                         awslc_prov_signature_pkey_ctx(sig), &mode)) {
    return 0;
  }
  switch (mode) {
    case RSA_PKCS1_PADDING:
      return AWSLC_PROV_RSA_PADDING_PKCS1;
    case RSA_NO_PADDING:
      return AWSLC_PROV_RSA_PADDING_NONE;
    case RSA_PKCS1_PSS_PADDING:
      return AWSLC_PROV_RSA_PADDING_PSS;
    default:
      return 0;
  }
}

// The MGF1 digest under PSS padding, or NULL for any other padding.
static const EVP_MD *awslc_prov_rsa_sig_mgf1_md(
    const AWSLC_PROV_SIGNATURE *sig) {
  const EVP_MD *md = NULL;

  if (sig == NULL || !awslc_prov_rsa_sig_is_pss(sig)) {
    return NULL;
  }
  return EVP_PKEY_CTX_get_rsa_mgf1_md(awslc_prov_signature_pkey_ctx(sig), &md)
             ? md
             : NULL;
}

const char *awslc_prov_be_rsa_sig_mgf1_digest(const void *sig) {
  return awslc_prov_digest_md_name(
      awslc_prov_rsa_sig_mgf1_md((const AWSLC_PROV_SIGNATURE *)sig));
}

int awslc_prov_be_rsa_sig_pss_saltlen(const void *sig) {
  return sig == NULL ? 0 : ((const AWSLC_PROV_SIGNATURE *)sig)->saltlen;
}

// |sig->saltlen| as OpenSSL resolves it for the AlgorithmIdentifier, the same
// on sign and verify.
static int awslc_prov_rsa_sig_aid_saltlen(const AWSLC_PROV_SIGNATURE *sig,
                                          const EVP_MD *md) {
  const int digest_len = (int)EVP_MD_size(md);
  const int max = awslc_prov_rsa_sig_max_saltlen(sig, md);

  switch (sig->saltlen) {
    case AWSLC_PROV_RSA_PSS_SALTLEN_DIGEST:
      return digest_len;
    case AWSLC_PROV_RSA_PSS_SALTLEN_AUTO_DIGEST_MAX:
      return max < digest_len ? max : digest_len;
    case AWSLC_PROV_RSA_PSS_SALTLEN_AUTO:
    case AWSLC_PROV_RSA_PSS_SALTLEN_MAX:
      return max;
    default:
      return sig->saltlen;
  }
}

// RFC 5280 section 4.1.1.2, filled in for RSA by RFC 8017 appendix A.2:
//
//   AlgorithmIdentifier ::= SEQUENCE {
//     algorithm   OBJECT IDENTIFIER,
//     parameters  ANY DEFINED BY algorithm OPTIONAL }
//
// PKCS#1 v1.5 (A.2.4): |algorithm| names the digest's signature, such as
// sha256WithRSAEncryption, and |parameters| is NULL.
//
// PSS (A.2.3): |algorithm| is id-RSASSA-PSS and |parameters| is
// RSASSA-PSS-params, from awslc_prov_rsa_marshal_pss_params, with a special
// salt length resolved to an exact one.
//
// No padding, or no digest, names no signature, so it fails.
int awslc_prov_be_rsa_sig_get_algorithm_id(const void *sig_ptr,
                                           unsigned char *out, size_t out_size,
                                           size_t *out_len) {
  const AWSLC_PROV_SIGNATURE *sig = (const AWSLC_PROV_SIGNATURE *)sig_ptr;
  const EVP_MD *md = awslc_prov_signature_md(sig);
  const int padding = awslc_prov_be_rsa_sig_padding(sig);
  CBB cbb, algorithm, null;
  int ok = 0;

  if (md == NULL || !CBB_init(&cbb, 0)) {
    return 0;
  }
  if (padding == AWSLC_PROV_RSA_PADDING_PKCS1) {
    int sig_nid = NID_undef;

    ok = OBJ_find_sigid_by_algs(&sig_nid, EVP_MD_type(md), EVP_PKEY_RSA) &&
         CBB_add_asn1(&cbb, &algorithm, CBS_ASN1_SEQUENCE) &&
         OBJ_nid2cbb(&algorithm, sig_nid) &&
         CBB_add_asn1(&algorithm, &null, CBS_ASN1_NULL);
  } else if (padding == AWSLC_PROV_RSA_PADDING_PSS) {
    const EVP_MD *mgf1_md = awslc_prov_rsa_sig_mgf1_md(sig);
    const int saltlen = awslc_prov_rsa_sig_aid_saltlen(sig, md);

    ok = mgf1_md != NULL && saltlen >= 0 &&
         CBB_add_asn1(&cbb, &algorithm, CBS_ASN1_SEQUENCE) &&
         OBJ_nid2cbb(&algorithm, NID_rsassaPss) &&
         awslc_prov_rsa_marshal_pss_params(&algorithm, md, mgf1_md, saltlen);
  }
  return awslc_prov_cbb_finish(&cbb, ok, out, out_size, out_len);
}
