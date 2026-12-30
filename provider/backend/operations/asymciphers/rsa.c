// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

#include <openssl/digest.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/mem.h>
#include <openssl/rand.h>
#include <openssl/rsa.h>

#include <stdint.h>

#include "backend/operations/rsa.h"
#include "backend/utils.h"
#include "boundary/operations/rsa.h"

// The least PKCS#1 v1.5 adds: 0x00, 0x02, eight bytes of padding, and 0x00.
#define AWSLC_PROV_RSA_PKCS1_OVERHEAD 11

static EVP_PKEY_CTX *awslc_prov_rsa_crypt_ctx_new(void *rsa, int pss_key,
                                                  int encrypting) {
  EVP_PKEY *pkey = awslc_prov_rsa_pkey_new((RSA *)rsa, pss_key);
  EVP_PKEY_CTX *ctx = NULL;

  if (pkey == NULL) {
    return NULL;
  }
  ctx = EVP_PKEY_CTX_new(pkey, NULL);
  EVP_PKEY_free(pkey);
  if (ctx != NULL &&
      !(encrypting ? EVP_PKEY_encrypt_init(ctx) : EVP_PKEY_decrypt_init(ctx))) {
    EVP_PKEY_CTX_free(ctx);
    return NULL;
  }
  return ctx;
}

int awslc_prov_be_rsa_crypt_supported(void *rsa, int pss_key, int encrypting) {
  EVP_PKEY_CTX *ctx = awslc_prov_rsa_crypt_ctx_new(rsa, pss_key, encrypting);
  const int ok = ctx != NULL;

  EVP_PKEY_CTX_free(ctx);
  return ok;
}

static int awslc_prov_rsa_crypt_set_oaep(
    EVP_PKEY_CTX *ctx, const AWSLC_PROV_RSA_CRYPT_PARAMS *params) {
  const EVP_MD *md = awslc_prov_digest_md(params->oaep_digest);
  uint8_t *label = NULL;

  // AWS-LC takes OAEP's parameters only once OAEP is the padding.
  if (md == NULL ||
      !EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_OAEP_PADDING) ||
      !EVP_PKEY_CTX_set_rsa_oaep_md(ctx, md)) {
    return 0;
  }
  if (params->mgf1_digest != NULL) {
    const EVP_MD *mgf1_md = awslc_prov_digest_md(params->mgf1_digest);

    if (mgf1_md == NULL || !EVP_PKEY_CTX_set_rsa_mgf1_md(ctx, mgf1_md)) {
      return 0;
    }
  }
  if (params->oaep_label_len == 0) {
    return 1;
  }
  label = OPENSSL_memdup(params->oaep_label, params->oaep_label_len);
  if (label == NULL ||
      !EVP_PKEY_CTX_set0_rsa_oaep_label(ctx, label, params->oaep_label_len)) {
    OPENSSL_free(label);
    return 0;
  }
  return 1;
}

static int awslc_prov_rsa_crypt(void *rsa,
                                const AWSLC_PROV_RSA_CRYPT_PARAMS *params,
                                int encrypting, unsigned char *out,
                                size_t *out_len, size_t out_size,
                                const unsigned char *in, size_t in_len) {
  EVP_PKEY_CTX *ctx = awslc_prov_rsa_crypt_ctx_new(rsa, 0, encrypting);
  size_t len = out_size;
  int ok = 0;

  if (ctx == NULL) {
    return 0;
  }
  switch (params->padding) {
    case AWSLC_PROV_RSA_PADDING_PKCS1:
      ok = EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_PADDING);
      break;
    case AWSLC_PROV_RSA_PADDING_NONE:
      ok = EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_NO_PADDING);
      break;
    case AWSLC_PROV_RSA_PADDING_OAEP:
      ok = awslc_prov_rsa_crypt_set_oaep(ctx, params);
      break;
    default:
      OPENSSL_PUT_ERROR(RSA, RSA_R_UNKNOWN_PADDING_TYPE);
      break;
  }
  ok = ok && (encrypting ? EVP_PKEY_encrypt(ctx, out, &len, in, in_len)
                         : EVP_PKEY_decrypt(ctx, out, &len, in, in_len));
  EVP_PKEY_CTX_free(ctx);
  if (ok) {
    *out_len = len;
  }
  return ok;
}

// Returns |a|, hiding what the compiler knows of its value, which it could
// otherwise use to turn arithmetic on a secret into a branch.
static uint32_t awslc_prov_ct_hide(uint32_t a) {
  __asm__("" : "+r"(a) : /* no inputs */);
  return a;
}

// All ones when |a| is zero, and zero otherwise. |a| must be under 2^31.
static uint32_t awslc_prov_ct_is_zero(uint32_t a) {
  return awslc_prov_ct_hide(0u - (awslc_prov_ct_hide(a - 1) >> 31));
}

// All ones when the two bytes at |in| are |version|, and zero otherwise.
static uint32_t awslc_prov_ct_is_version(const uint8_t *in, unsigned version) {
  return awslc_prov_ct_is_zero((in[0] ^ ((version >> 8) & 0xff)) |
                               (in[1] ^ (version & 0xff)));
}

// RFC 5246 section 7.4.7.1. An attacker who can tell valid padding, or a valid
// version, from an invalid one can decrypt any recorded premaster secret, so
// between the RSA operation and the return no branch, loop bound, or index may
// depend on |em|.
static int awslc_prov_rsa_decrypt_tls_premaster(
    void *rsa, const AWSLC_PROV_RSA_CRYPT_PARAMS *params, unsigned char *out,
    const unsigned char *in, size_t in_len) {
  const AWSLC_PROV_RSA_CRYPT_PARAMS raw = {.padding =
                                               AWSLC_PROV_RSA_PADDING_NONE};
  const size_t em_len = RSA_size((const RSA *)rsa);
  uint8_t random[AWSLC_PROV_TLS_PREMASTER_SIZE];
  uint8_t *em = NULL;
  size_t len = 0;

  if (em_len < AWSLC_PROV_RSA_PKCS1_OVERHEAD + AWSLC_PROV_TLS_PREMASTER_SIZE) {
    OPENSSL_PUT_ERROR(RSA, RSA_R_KEY_SIZE_TOO_SMALL);
    return 0;
  }
  em = OPENSSL_malloc(em_len);
  // The unpadded decryption fails only on what the attacker already knows: the
  // ciphertext's length, and whether it is in range for the modulus.
  if (em == NULL || !RAND_bytes(random, sizeof(random)) ||
      !awslc_prov_rsa_crypt(rsa, &raw, 0, em, &len, em_len, in, in_len) ||
      len != em_len) {
    OPENSSL_free(em);
    return 0;
  }

  // RFC 8017 section 7.2.1, with the premaster secret's length known:
  //
  //   EM = 0x00 || 0x02 || PS || 0x00 || version || random
  //
  // where no byte of PS is zero.
  const uint8_t *premaster = em + em_len - AWSLC_PROV_TLS_PREMASTER_SIZE;
  const size_t separator = em_len - AWSLC_PROV_TLS_PREMASTER_SIZE - 1;
  uint32_t good =
      awslc_prov_ct_is_zero(em[0]) & awslc_prov_ct_is_zero(em[1] ^ 2u);
  for (size_t i = 2; i < separator; i++) {
    good = awslc_prov_ct_hide(good & ~awslc_prov_ct_is_zero(em[i]));
  }
  good &= awslc_prov_ct_is_zero(em[separator]);

  uint32_t version_good =
      awslc_prov_ct_is_version(premaster, params->tls_client_version);
  if (params->tls_negotiated_version != 0) {
    version_good |=
        awslc_prov_ct_is_version(premaster, params->tls_negotiated_version);
  }
  good &= version_good;

  // Hidden separately, the masks are not known to be complements, which a
  // compiler could rewrite as a conditional.
  const uint32_t keep = awslc_prov_ct_hide(good);
  const uint32_t replace = awslc_prov_ct_hide(~good);
  for (size_t i = 0; i < AWSLC_PROV_TLS_PREMASTER_SIZE; i++) {
    out[i] = (uint8_t)((premaster[i] & keep) | (random[i] & replace));
  }
  OPENSSL_cleanse(random, sizeof(random));
  OPENSSL_cleanse(em, em_len);
  OPENSSL_free(em);
  return 1;
}

int awslc_prov_be_rsa_encrypt(void *rsa,
                              const AWSLC_PROV_RSA_CRYPT_PARAMS *params,
                              unsigned char *out, size_t *out_len,
                              size_t out_size, const unsigned char *in,
                              size_t in_len) {
  return awslc_prov_rsa_crypt(rsa, params, 1, out, out_len, out_size, in,
                              in_len);
}

int awslc_prov_be_rsa_decrypt(void *rsa,
                              const AWSLC_PROV_RSA_CRYPT_PARAMS *params,
                              unsigned char *out, size_t *out_len,
                              size_t out_size, const unsigned char *in,
                              size_t in_len) {
  if (params->padding != AWSLC_PROV_RSA_PADDING_TLS_PREMASTER) {
    return awslc_prov_rsa_crypt(rsa, params, 0, out, out_len, out_size, in,
                                in_len);
  }
  if (out != NULL &&
      !awslc_prov_rsa_decrypt_tls_premaster(rsa, params, out, in, in_len)) {
    return 0;
  }
  *out_len = AWSLC_PROV_TLS_PREMASTER_SIZE;
  return 1;
}
