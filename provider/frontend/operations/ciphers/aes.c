// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

// Front side: the AES cipher rows, each over the generic or the AEAD cipher
// slots.

#include <openssl/evp.h>

#include "boundary/operations/aes.h"
#include "frontend/operations/ciphers/aead.h"
#include "frontend/operations/ciphers/ciphers.h"

// AES-128-ECB

static const AWSLC_PROV_CIPHER awslc_prov_aes_128_ecb = {
    .name = "AES-128-ECB",
    .evp_cipher = awslc_prov_be_aes_128_ecb_evp_cipher,
    .mode = EVP_CIPH_ECB_MODE,
};

AWSLC_PROV_DECLARE_CIPHER_SLOTS(aes_128_ecb);

static void *awslc_prov_aes_128_ecb_newctx(void *provctx) {
  return awslc_prov_cipher_newctx(provctx, &awslc_prov_aes_128_ecb);
}

static int awslc_prov_aes_128_ecb_get_params(OSSL_PARAM params[]) {
  return awslc_prov_cipher_get_params(params, &awslc_prov_aes_128_ecb);
}

AWSLC_PROV_CIPHER_DISPATCH_TABLE(aes_128_ecb, cipher, cipher);

// AES-192-ECB

static const AWSLC_PROV_CIPHER awslc_prov_aes_192_ecb = {
    .name = "AES-192-ECB",
    .evp_cipher = awslc_prov_be_aes_192_ecb_evp_cipher,
    .mode = EVP_CIPH_ECB_MODE,
};

AWSLC_PROV_DECLARE_CIPHER_SLOTS(aes_192_ecb);

static void *awslc_prov_aes_192_ecb_newctx(void *provctx) {
  return awslc_prov_cipher_newctx(provctx, &awslc_prov_aes_192_ecb);
}

static int awslc_prov_aes_192_ecb_get_params(OSSL_PARAM params[]) {
  return awslc_prov_cipher_get_params(params, &awslc_prov_aes_192_ecb);
}

AWSLC_PROV_CIPHER_DISPATCH_TABLE(aes_192_ecb, cipher, cipher);

// AES-256-ECB

static const AWSLC_PROV_CIPHER awslc_prov_aes_256_ecb = {
    .name = "AES-256-ECB",
    .evp_cipher = awslc_prov_be_aes_256_ecb_evp_cipher,
    .mode = EVP_CIPH_ECB_MODE,
};

AWSLC_PROV_DECLARE_CIPHER_SLOTS(aes_256_ecb);

static void *awslc_prov_aes_256_ecb_newctx(void *provctx) {
  return awslc_prov_cipher_newctx(provctx, &awslc_prov_aes_256_ecb);
}

static int awslc_prov_aes_256_ecb_get_params(OSSL_PARAM params[]) {
  return awslc_prov_cipher_get_params(params, &awslc_prov_aes_256_ecb);
}

AWSLC_PROV_CIPHER_DISPATCH_TABLE(aes_256_ecb, cipher, cipher);

// AES-128-CBC

static const AWSLC_PROV_CIPHER awslc_prov_aes_128_cbc = {
    .name = "AES-128-CBC",
    .evp_cipher = awslc_prov_be_aes_128_cbc_evp_cipher,
    .mode = EVP_CIPH_CBC_MODE,
};

AWSLC_PROV_DECLARE_CIPHER_SLOTS(aes_128_cbc);

static void *awslc_prov_aes_128_cbc_newctx(void *provctx) {
  return awslc_prov_cipher_newctx(provctx, &awslc_prov_aes_128_cbc);
}

static int awslc_prov_aes_128_cbc_get_params(OSSL_PARAM params[]) {
  return awslc_prov_cipher_get_params(params, &awslc_prov_aes_128_cbc);
}

AWSLC_PROV_CIPHER_DISPATCH_TABLE(aes_128_cbc, cipher, cipher);

// AES-192-CBC

static const AWSLC_PROV_CIPHER awslc_prov_aes_192_cbc = {
    .name = "AES-192-CBC",
    .evp_cipher = awslc_prov_be_aes_192_cbc_evp_cipher,
    .mode = EVP_CIPH_CBC_MODE,
};

AWSLC_PROV_DECLARE_CIPHER_SLOTS(aes_192_cbc);

static void *awslc_prov_aes_192_cbc_newctx(void *provctx) {
  return awslc_prov_cipher_newctx(provctx, &awslc_prov_aes_192_cbc);
}

static int awslc_prov_aes_192_cbc_get_params(OSSL_PARAM params[]) {
  return awslc_prov_cipher_get_params(params, &awslc_prov_aes_192_cbc);
}

AWSLC_PROV_CIPHER_DISPATCH_TABLE(aes_192_cbc, cipher, cipher);

// AES-256-CBC

static const AWSLC_PROV_CIPHER awslc_prov_aes_256_cbc = {
    .name = "AES-256-CBC",
    .evp_cipher = awslc_prov_be_aes_256_cbc_evp_cipher,
    .mode = EVP_CIPH_CBC_MODE,
};

AWSLC_PROV_DECLARE_CIPHER_SLOTS(aes_256_cbc);

static void *awslc_prov_aes_256_cbc_newctx(void *provctx) {
  return awslc_prov_cipher_newctx(provctx, &awslc_prov_aes_256_cbc);
}

static int awslc_prov_aes_256_cbc_get_params(OSSL_PARAM params[]) {
  return awslc_prov_cipher_get_params(params, &awslc_prov_aes_256_cbc);
}

AWSLC_PROV_CIPHER_DISPATCH_TABLE(aes_256_cbc, cipher, cipher);

// AES-128-CFB

static const AWSLC_PROV_CIPHER awslc_prov_aes_128_cfb = {
    .name = "AES-128-CFB",
    .evp_cipher = awslc_prov_be_aes_128_cfb_evp_cipher,
    .mode = EVP_CIPH_CFB_MODE,
};

AWSLC_PROV_DECLARE_CIPHER_SLOTS(aes_128_cfb);

static void *awslc_prov_aes_128_cfb_newctx(void *provctx) {
  return awslc_prov_cipher_newctx(provctx, &awslc_prov_aes_128_cfb);
}

static int awslc_prov_aes_128_cfb_get_params(OSSL_PARAM params[]) {
  return awslc_prov_cipher_get_params(params, &awslc_prov_aes_128_cfb);
}

AWSLC_PROV_CIPHER_DISPATCH_TABLE(aes_128_cfb, cipher, cipher);

// AES-192-CFB

static const AWSLC_PROV_CIPHER awslc_prov_aes_192_cfb = {
    .name = "AES-192-CFB",
    .evp_cipher = awslc_prov_be_aes_192_cfb_evp_cipher,
    .mode = EVP_CIPH_CFB_MODE,
};

AWSLC_PROV_DECLARE_CIPHER_SLOTS(aes_192_cfb);

static void *awslc_prov_aes_192_cfb_newctx(void *provctx) {
  return awslc_prov_cipher_newctx(provctx, &awslc_prov_aes_192_cfb);
}

static int awslc_prov_aes_192_cfb_get_params(OSSL_PARAM params[]) {
  return awslc_prov_cipher_get_params(params, &awslc_prov_aes_192_cfb);
}

AWSLC_PROV_CIPHER_DISPATCH_TABLE(aes_192_cfb, cipher, cipher);

// AES-256-CFB

static const AWSLC_PROV_CIPHER awslc_prov_aes_256_cfb = {
    .name = "AES-256-CFB",
    .evp_cipher = awslc_prov_be_aes_256_cfb_evp_cipher,
    .mode = EVP_CIPH_CFB_MODE,
};

AWSLC_PROV_DECLARE_CIPHER_SLOTS(aes_256_cfb);

static void *awslc_prov_aes_256_cfb_newctx(void *provctx) {
  return awslc_prov_cipher_newctx(provctx, &awslc_prov_aes_256_cfb);
}

static int awslc_prov_aes_256_cfb_get_params(OSSL_PARAM params[]) {
  return awslc_prov_cipher_get_params(params, &awslc_prov_aes_256_cfb);
}

AWSLC_PROV_CIPHER_DISPATCH_TABLE(aes_256_cfb, cipher, cipher);

// AES-128-CTR

static const AWSLC_PROV_CIPHER awslc_prov_aes_128_ctr = {
    .name = "AES-128-CTR",
    .evp_cipher = awslc_prov_be_aes_128_ctr_evp_cipher,
    .mode = EVP_CIPH_CTR_MODE,
};

AWSLC_PROV_DECLARE_CIPHER_SLOTS(aes_128_ctr);

static void *awslc_prov_aes_128_ctr_newctx(void *provctx) {
  return awslc_prov_cipher_newctx(provctx, &awslc_prov_aes_128_ctr);
}

static int awslc_prov_aes_128_ctr_get_params(OSSL_PARAM params[]) {
  return awslc_prov_cipher_get_params(params, &awslc_prov_aes_128_ctr);
}

AWSLC_PROV_CIPHER_DISPATCH_TABLE(aes_128_ctr, cipher, cipher);

// AES-192-CTR

static const AWSLC_PROV_CIPHER awslc_prov_aes_192_ctr = {
    .name = "AES-192-CTR",
    .evp_cipher = awslc_prov_be_aes_192_ctr_evp_cipher,
    .mode = EVP_CIPH_CTR_MODE,
};

AWSLC_PROV_DECLARE_CIPHER_SLOTS(aes_192_ctr);

static void *awslc_prov_aes_192_ctr_newctx(void *provctx) {
  return awslc_prov_cipher_newctx(provctx, &awslc_prov_aes_192_ctr);
}

static int awslc_prov_aes_192_ctr_get_params(OSSL_PARAM params[]) {
  return awslc_prov_cipher_get_params(params, &awslc_prov_aes_192_ctr);
}

AWSLC_PROV_CIPHER_DISPATCH_TABLE(aes_192_ctr, cipher, cipher);

// AES-256-CTR

static const AWSLC_PROV_CIPHER awslc_prov_aes_256_ctr = {
    .name = "AES-256-CTR",
    .evp_cipher = awslc_prov_be_aes_256_ctr_evp_cipher,
    .mode = EVP_CIPH_CTR_MODE,
};

AWSLC_PROV_DECLARE_CIPHER_SLOTS(aes_256_ctr);

static void *awslc_prov_aes_256_ctr_newctx(void *provctx) {
  return awslc_prov_cipher_newctx(provctx, &awslc_prov_aes_256_ctr);
}

static int awslc_prov_aes_256_ctr_get_params(OSSL_PARAM params[]) {
  return awslc_prov_cipher_get_params(params, &awslc_prov_aes_256_ctr);
}

AWSLC_PROV_CIPHER_DISPATCH_TABLE(aes_256_ctr, cipher, cipher);

// AES-256-XTS

static const AWSLC_PROV_CIPHER awslc_prov_aes_256_xts = {
    .name = "AES-256-XTS",
    .evp_cipher = awslc_prov_be_aes_256_xts_evp_cipher,
    .mode = EVP_CIPH_XTS_MODE,
    .custom_iv = 1,
};

AWSLC_PROV_DECLARE_CIPHER_SLOTS(aes_256_xts);

static void *awslc_prov_aes_256_xts_newctx(void *provctx) {
  return awslc_prov_cipher_newctx(provctx, &awslc_prov_aes_256_xts);
}

static int awslc_prov_aes_256_xts_get_params(OSSL_PARAM params[]) {
  return awslc_prov_cipher_get_params(params, &awslc_prov_aes_256_xts);
}

AWSLC_PROV_CIPHER_DISPATCH_TABLE(aes_256_xts, cipher, cipher);

// AES-128-GCM

static const AWSLC_PROV_CIPHER awslc_prov_aes_128_gcm = {
    .name = "AES-128-GCM",
    .evp_cipher = awslc_prov_be_aes_128_gcm_evp_cipher,
    .mode = EVP_CIPH_GCM_MODE,
    .aead = 1,
};

AWSLC_PROV_DECLARE_CIPHER_SLOTS(aes_128_gcm);

static void *awslc_prov_aes_128_gcm_newctx(void *provctx) {
  return awslc_prov_aead_newctx(provctx, &awslc_prov_aes_128_gcm);
}

static int awslc_prov_aes_128_gcm_get_params(OSSL_PARAM params[]) {
  return awslc_prov_cipher_get_params(params, &awslc_prov_aes_128_gcm);
}

AWSLC_PROV_CIPHER_DISPATCH_TABLE(aes_128_gcm, aead, gcm);

// AES-192-GCM

static const AWSLC_PROV_CIPHER awslc_prov_aes_192_gcm = {
    .name = "AES-192-GCM",
    .evp_cipher = awslc_prov_be_aes_192_gcm_evp_cipher,
    .mode = EVP_CIPH_GCM_MODE,
    .aead = 1,
};

AWSLC_PROV_DECLARE_CIPHER_SLOTS(aes_192_gcm);

static void *awslc_prov_aes_192_gcm_newctx(void *provctx) {
  return awslc_prov_aead_newctx(provctx, &awslc_prov_aes_192_gcm);
}

static int awslc_prov_aes_192_gcm_get_params(OSSL_PARAM params[]) {
  return awslc_prov_cipher_get_params(params, &awslc_prov_aes_192_gcm);
}

AWSLC_PROV_CIPHER_DISPATCH_TABLE(aes_192_gcm, aead, gcm);

// AES-256-GCM

static const AWSLC_PROV_CIPHER awslc_prov_aes_256_gcm = {
    .name = "AES-256-GCM",
    .evp_cipher = awslc_prov_be_aes_256_gcm_evp_cipher,
    .mode = EVP_CIPH_GCM_MODE,
    .aead = 1,
};

AWSLC_PROV_DECLARE_CIPHER_SLOTS(aes_256_gcm);

static void *awslc_prov_aes_256_gcm_newctx(void *provctx) {
  return awslc_prov_aead_newctx(provctx, &awslc_prov_aes_256_gcm);
}

static int awslc_prov_aes_256_gcm_get_params(OSSL_PARAM params[]) {
  return awslc_prov_cipher_get_params(params, &awslc_prov_aes_256_gcm);
}

AWSLC_PROV_CIPHER_DISPATCH_TABLE(aes_256_gcm, aead, gcm);

// AES-128-CCM

static const AWSLC_PROV_CIPHER awslc_prov_aes_128_ccm = {
    .name = "AES-128-CCM",
    .evp_cipher = awslc_prov_be_aes_128_ccm_evp_cipher,
    .mode = EVP_CIPH_CCM_MODE,
    .aead = 1,
    // AWS-LC's EVP_CIPHER reports the longest nonce its length parameter
    // allows, 13, where OpenSSL names the cipher by its default of 12.
    .iv_len = 12,
};

AWSLC_PROV_DECLARE_CIPHER_SLOTS(aes_128_ccm);

static void *awslc_prov_aes_128_ccm_newctx(void *provctx) {
  return awslc_prov_aead_newctx(provctx, &awslc_prov_aes_128_ccm);
}

static int awslc_prov_aes_128_ccm_get_params(OSSL_PARAM params[]) {
  return awslc_prov_cipher_get_params(params, &awslc_prov_aes_128_ccm);
}

AWSLC_PROV_CIPHER_DISPATCH_TABLE(aes_128_ccm, aead, aead);

// AES-192-CCM

static const AWSLC_PROV_CIPHER awslc_prov_aes_192_ccm = {
    .name = "AES-192-CCM",
    .evp_cipher = awslc_prov_be_aes_192_ccm_evp_cipher,
    .mode = EVP_CIPH_CCM_MODE,
    .aead = 1,
    // AWS-LC's EVP_CIPHER reports the longest nonce its length parameter
    // allows, 13, where OpenSSL names the cipher by its default of 12.
    .iv_len = 12,
};

AWSLC_PROV_DECLARE_CIPHER_SLOTS(aes_192_ccm);

static void *awslc_prov_aes_192_ccm_newctx(void *provctx) {
  return awslc_prov_aead_newctx(provctx, &awslc_prov_aes_192_ccm);
}

static int awslc_prov_aes_192_ccm_get_params(OSSL_PARAM params[]) {
  return awslc_prov_cipher_get_params(params, &awslc_prov_aes_192_ccm);
}

AWSLC_PROV_CIPHER_DISPATCH_TABLE(aes_192_ccm, aead, aead);

// AES-256-CCM

static const AWSLC_PROV_CIPHER awslc_prov_aes_256_ccm = {
    .name = "AES-256-CCM",
    .evp_cipher = awslc_prov_be_aes_256_ccm_evp_cipher,
    .mode = EVP_CIPH_CCM_MODE,
    .aead = 1,
    // AWS-LC's EVP_CIPHER reports the longest nonce its length parameter
    // allows, 13, where OpenSSL names the cipher by its default of 12.
    .iv_len = 12,
};

AWSLC_PROV_DECLARE_CIPHER_SLOTS(aes_256_ccm);

static void *awslc_prov_aes_256_ccm_newctx(void *provctx) {
  return awslc_prov_aead_newctx(provctx, &awslc_prov_aes_256_ccm);
}

static int awslc_prov_aes_256_ccm_get_params(OSSL_PARAM params[]) {
  return awslc_prov_cipher_get_params(params, &awslc_prov_aes_256_ccm);
}

AWSLC_PROV_CIPHER_DISPATCH_TABLE(aes_256_ccm, aead, aead);
