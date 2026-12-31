// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

// Ed25519ph calls the curve25519.h functions: EVP_DigestSign and
// EVP_DigestVerify take no context and never report it FIPS approved.

#include <openssl/bytestring.h>
#include <openssl/curve25519.h>
#include <openssl/digest.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/mem.h>
#include <openssl/nid.h>
#include <openssl/obj.h>

#include "backend/utils.h"
#include "boundary/evp_pkey.h"
#include "boundary/operations/ecx.h"

int awslc_prov_be_ed25519_sign(const void *key, const unsigned char *msg,
                               size_t msg_len, unsigned char *sig) {
  EVP_MD_CTX *ctx = EVP_MD_CTX_new();
  size_t sig_len = ED25519_SIGNATURE_LEN;
  const int ok = ctx != NULL &&
                 EVP_DigestSignInit(ctx, NULL, NULL, NULL, (EVP_PKEY *)key) &&
                 EVP_DigestSign(ctx, sig, &sig_len, msg, msg_len);

  EVP_MD_CTX_free(ctx);
  return ok;
}

int awslc_prov_be_ed25519_verify(const void *key, const unsigned char *msg,
                                 size_t msg_len, const unsigned char *sig,
                                 size_t sig_len) {
  EVP_MD_CTX *ctx = EVP_MD_CTX_new();
  const int ok = ctx != NULL &&
                 EVP_DigestVerifyInit(ctx, NULL, NULL, NULL, (EVP_PKEY *)key) &&
                 EVP_DigestVerify(ctx, sig, sig_len, msg, msg_len);

  EVP_MD_CTX_free(ctx);
  return ok;
}

// AWS-LC reads exactly 64 bytes of digest.
static int awslc_prov_ed25519ph_input_ok(int prehashed, size_t input_len) {
  if (prehashed && input_len != SHA512_DIGEST_LENGTH) {
    OPENSSL_PUT_ERROR(EVP, EVP_R_INVALID_DIGEST_LENGTH);
    return 0;
  }
  return 1;
}

int awslc_prov_be_ed25519ph_sign(const void *key, int prehashed,
                                 const unsigned char *context,
                                 size_t context_len, const unsigned char *input,
                                 size_t input_len, unsigned char *sig) {
  // AWS-LC's expanded private key is the seed followed by the public key.
  uint8_t priv[ED25519_PRIVATE_KEY_LEN];
  size_t len = 0;
  int ok = awslc_prov_ed25519ph_input_ok(prehashed, input_len) &&
           awslc_prov_be_pkey_get_private(key, priv, ED25519_SEED_LEN, &len) &&
           awslc_prov_be_pkey_get_public(key, priv + ED25519_SEED_LEN,
                                         ED25519_PUBLIC_KEY_LEN, &len);

  if (ok) {
    ok =
        prehashed
            ? ED25519ph_sign_digest(sig, input, priv, context, context_len)
            : ED25519ph_sign(sig, input, input_len, priv, context, context_len);
  }
  OPENSSL_cleanse(priv, sizeof(priv));
  return ok;
}

int awslc_prov_be_ed25519ph_verify(const void *key, int prehashed,
                                   const unsigned char *context,
                                   size_t context_len,
                                   const unsigned char *input, size_t input_len,
                                   const unsigned char *sig, size_t sig_len) {
  uint8_t pub[ED25519_PUBLIC_KEY_LEN];
  size_t len = 0;
  int ok = 0;

  if (!awslc_prov_ed25519ph_input_ok(prehashed, input_len) ||
      !awslc_prov_be_pkey_get_public(key, pub, sizeof(pub), &len)) {
    return 0;
  }
  // AWS-LC reads exactly 64 bytes of signature and queues no error for a
  // mismatch.
  if (sig_len == ED25519_SIGNATURE_LEN) {
    ok = prehashed
             ? ED25519ph_verify_digest(input, sig, pub, context, context_len)
             : ED25519ph_verify(input, input_len, sig, pub, context,
                                context_len);
  }
  if (!ok) {
    OPENSSL_PUT_ERROR(EVP, EVP_R_INVALID_SIGNATURE);
  }
  return ok;
}

int awslc_prov_be_ed25519_get_algorithm_id(const void *key, unsigned char *out,
                                           size_t out_size, size_t *out_len) {
  CBB cbb, algorithm;

  (void)key;
  if (!CBB_init(&cbb, 0)) {
    return 0;
  }
  // RFC 8410 section 3: the parameters are absent.
  const int ok = CBB_add_asn1(&cbb, &algorithm, CBS_ASN1_SEQUENCE) &&
                 OBJ_nid2cbb(&algorithm, NID_ED25519);
  return awslc_prov_cbb_finish(&cbb, ok, out, out_size, out_len);
}
