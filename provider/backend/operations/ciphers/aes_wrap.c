// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

// Back side: AES key wrap over AWS-LC's AES_KEY functions. Its one wrap
// EVP_CIPHER covers only AES-256-WRAP and is never credited by the service
// indicator.

#include <openssl/aes.h>
#include <openssl/mem.h>

#include "boundary/operations/aes.h"

static int awslc_prov_aes_wrap_set_key(AES_KEY *aes, const unsigned char *key,
                                       size_t key_len, int encrypt) {
  const unsigned bits = (unsigned)key_len * 8;

  return (encrypt ? AES_set_encrypt_key(key, bits, aes)
                  : AES_set_decrypt_key(key, bits, aes)) == 0;
}

int awslc_prov_be_aes_wrap(const unsigned char *key, size_t key_len,
                           const unsigned char *iv, int encrypt,
                           unsigned char *out, size_t *out_len,
                           const unsigned char *in, size_t in_len) {
  AES_KEY aes;
  int len = -1;

  if (key == NULL || out == NULL || out_len == NULL || in == NULL) {
    return 0;
  }
  if (awslc_prov_aes_wrap_set_key(&aes, key, key_len, encrypt)) {
    len = encrypt ? AES_wrap_key(&aes, iv, out, in, in_len)
                  : AES_unwrap_key(&aes, iv, out, in, in_len);
  }
  OPENSSL_cleanse(&aes, sizeof(aes));
  if (len < 0) {
    return 0;
  }
  *out_len = (size_t)len;
  return 1;
}

int awslc_prov_be_aes_wrap_pad(const unsigned char *key, size_t key_len,
                               int encrypt, unsigned char *out, size_t *out_len,
                               size_t out_size, const unsigned char *in,
                               size_t in_len) {
  AES_KEY aes;
  int ok = 0;

  if (key == NULL || out == NULL || out_len == NULL || in == NULL) {
    return 0;
  }
  if (awslc_prov_aes_wrap_set_key(&aes, key, key_len, encrypt)) {
    ok = encrypt
             ? AES_wrap_key_padded(&aes, out, out_len, out_size, in, in_len)
             : AES_unwrap_key_padded(&aes, out, out_len, out_size, in, in_len);
  }
  OPENSSL_cleanse(&aes, sizeof(aes));
  return ok;
}
