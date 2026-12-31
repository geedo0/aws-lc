// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

#include <openssl/kdf.h>

#include <openssl/digest.h>
#include <openssl/ecdh.h>
#include <openssl/err.h>
#include <openssl/mem.h>

#include "../fipsmodule/cpucap/internal.h"
#include "../fipsmodule/service_indicator/internal.h"
#include "../internal.h"


int X963KDF(uint8_t *out_key, size_t out_len, const EVP_MD *digest,
            const uint8_t *secret, size_t secret_len, const uint8_t *info,
            size_t info_len) {
  SET_DIT_AUTO_RESET;

  if (out_key == NULL || out_len == 0 || digest == NULL || secret == NULL ||
      secret_len == 0 || (info == NULL && info_len != 0)) {
    OPENSSL_PUT_ERROR(ECDH, ERR_R_PASSED_NULL_PARAMETER);
    return 0;
  }

  const size_t digest_len = EVP_MD_size(digest);
  if (digest_len == 0) {
    // XOFs have no fixed output length.
    OPENSSL_PUT_ERROR(ECDH, ECDH_R_UNKNOWN_DIGEST_LENGTH);
    return 0;
  }

  // SEC 1 requires keydatalen < hashlen * (2^32 - 1), which also keeps
  // |counter| from wrapping.
  if (out_len / digest_len >= UINT32_MAX) {
    OPENSSL_PUT_ERROR(ECDH, ERR_R_OVERFLOW);
    return 0;
  }

  int ret = 0;
  uint8_t *out = out_key;
  size_t remaining = out_len;
  uint8_t block[EVP_MAX_MD_SIZE];
  EVP_MD_CTX ctx;
  EVP_MD_CTX_init(&ctx);

  // The hash calls below are approved services in their own right, but this KDF
  // is outside the FIPS module and must not be reported as approved.
  FIPS_service_indicator_lock_state();

  for (uint32_t counter = 1; remaining > 0; counter++) {
    uint8_t counter_be[4];
    CRYPTO_store_u32_be(counter_be, counter);
    if (!EVP_DigestInit_ex(&ctx, digest, NULL) ||
        !EVP_DigestUpdate(&ctx, secret, secret_len) ||
        !EVP_DigestUpdate(&ctx, counter_be, sizeof(counter_be)) ||
        !EVP_DigestUpdate(&ctx, info, info_len) ||
        !EVP_DigestFinal_ex(&ctx, block, NULL)) {
      OPENSSL_cleanse(out_key, out_len);
      goto err;
    }

    const size_t todo = remaining < digest_len ? remaining : digest_len;
    OPENSSL_memcpy(out, block, todo);
    out += todo;
    remaining -= todo;
  }

  ret = 1;

err:
  FIPS_service_indicator_unlock_state();
  EVP_MD_CTX_cleanup(&ctx);
  OPENSSL_cleanse(block, sizeof(block));
  return ret;
}
