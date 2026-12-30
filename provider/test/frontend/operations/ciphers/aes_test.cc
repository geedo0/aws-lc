// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

#include "test/frontend/operations/ciphers/ciphers_test.h"

#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/params.h>

#include <cctype>
#include <numeric>
#include <string>
#include <vector>

#include "boundary.h"

namespace awslc_provider_test {
namespace {

// The first two blocks of NIST SP 800-38A, appendix F.
constexpr char kPlaintext[] =
    "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51";
constexpr char kKey128[] = "2b7e151628aed2a6abf7158809cf4f3c";
constexpr char kKey192[] = "8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b";
constexpr char kKey256[] =
    "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4";
constexpr char kCbcIv[] = "000102030405060708090a0b0c0d0e0f";
constexpr char kCtrIv[] = "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff";
// IEEE Std 1619-2007, vector 10. Its plaintext differs, so the ciphertext below
// is from OpenSSL's default provider.
constexpr char kXtsKey[] =
    "2718281828459045235360287471352662497757247093699959574966967627"
    "3141592653589793238462643383279502884197169399375105820974944592";
constexpr char kXtsIv[] = "ff000000000000000000000000000000";

// How the provider tags AWS-LC's reasons.
constexpr int kAwslcLibCipher = 30;
constexpr int kAwslcCipherInvalidOperation = 112;
constexpr int kAwslcCipherXtsDuplicatedKeys = 138;

struct AesCase {
  const char *name;
  const char *key;
  const char *iv;
  const char *ciphertext;
};

constexpr AesCase kAesCases[] = {
    {"AES-128-ECB", kKey128, "",
     "3ad77bb40d7a3660a89ecaf32466ef97f5d3d58503b9699de785895a96fdbaaf"},
    {"AES-192-ECB", kKey192, "",
     "bd334f1d6e45f25ff712a214571fa5cc974104846d0ad3ad7734ecb3ecee4eef"},
    {"AES-256-ECB", kKey256, "",
     "f3eed1bdb5d2a03c064b5a7e3db181f8591ccb10d410ed26dc5ba74a31362870"},
    {"AES-128-CBC", kKey128, kCbcIv,
     "7649abac8119b246cee98e9b12e9197d5086cb9b507219ee95db113a917678b2"},
    {"AES-192-CBC", kKey192, kCbcIv,
     "4f021db243bc633d7178183a9fa071e8b4d9ada9ad7dedf4e5e738763f69145a"},
    {"AES-256-CBC", kKey256, kCbcIv,
     "f58c4c04d6e5f1ba779eabfb5f7bfbd69cfc4e967edb808d679f777bc6702c7d"},
    {"AES-128-CFB", kKey128, kCbcIv,
     "3b3fd92eb72dad20333449f8e83cfb4ac8a64537a0b3a93fcde3cdad9f1ce58b"},
    {"AES-192-CFB", kKey192, kCbcIv,
     "cdc80d6fddf18cab34c25909c99a417467ce7f7f81173621961a2b70171d3d7a"},
    {"AES-256-CFB", kKey256, kCbcIv,
     "dc7e84bfda79164b7ecd8486985d386039ffed143b28b1c832113c6331e5407b"},
    {"AES-128-CTR", kKey128, kCtrIv,
     "874d6191b620e3261bef6864990db6ce9806f66b7970fdff8617187bb9fffdff"},
    {"AES-192-CTR", kKey192, kCtrIv,
     "1abc932417521ca24f2b0459fe7e6e0b090339ec0aa6faefd5ccc2c6f4ce8e94"},
    {"AES-256-CTR", kKey256, kCtrIv,
     "601ec313775789a5b7a7f504bbf3d228f443e3ca4d62b59aca84e990cacaf5c5"},
    {"AES-256-XTS", kXtsKey, kXtsIv,
     "533d757d7fce3f7a9de2f1456d955eb11fb73059d1031ca2f19bee39bdd84619"},
};

class AesTest : public ProviderTest,
                public ::testing::WithParamInterface<AesCase> {
 protected:
  CipherPtr Fetch(const char *propq) {
    return CipherPtr(EVP_CIPHER_fetch(libctx(), GetParam().name, propq));
  }
};

// Each row is bound to the AWS-LC cipher it names. Updates are split off the
// block grid so the result also depends on AWS-LC's partial-block buffering,
// except in XTS, where an update is a whole data unit.
TEST_P(AesTest, EncryptsAndDecryptsKnownAnswer) {
  CipherPtr cipher = Fetch(kRequireAwslc);
  ASSERT_TRUE(cipher);
  const Bytes key = FromHex(GetParam().key);
  const Bytes iv = FromHex(GetParam().iv);
  const Bytes plaintext = FromHex(kPlaintext);
  const Bytes ciphertext = FromHex(GetParam().ciphertext);
  std::vector<size_t> chunks = {1, 0, 18};
  if (EVP_CIPHER_get_mode(cipher.get()) == EVP_CIPH_XTS_MODE) {
    chunks.clear();
  }

  Bytes out;
  ASSERT_TRUE(Crypt(cipher.get(), 1, key, iv, plaintext, 0, &out, chunks));
  EXPECT_EQ(ciphertext, out);
  ASSERT_TRUE(Crypt(cipher.get(), 0, key, iv, ciphertext, 0, &out, chunks));
  EXPECT_EQ(plaintext, out);
  EXPECT_EQ(0ul, ERR_peek_error());
}

// Everything libcrypto copies into the fetched EVP_CIPHER, which consumers
// read without asking the provider again.
TEST_P(AesTest, ReportsParametersLikeDefault) {
  CipherPtr ours = Fetch(kRequireAwslc);
  CipherPtr theirs = Fetch(kRequireDefault);
  ASSERT_TRUE(ours);
  ASSERT_TRUE(theirs);

  struct Report {
    unsigned int mode = 0;
    size_t keylen = 0, ivlen = 0, blocksize = 0;
    int aead = -1, custom_iv = -1, cts = -1, multiblock = -1, rand_key = -1;
  };
  auto report = [](EVP_CIPHER *cipher, Report *out) {
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_uint(OSSL_CIPHER_PARAM_MODE, &out->mode),
        OSSL_PARAM_construct_size_t(OSSL_CIPHER_PARAM_KEYLEN, &out->keylen),
        OSSL_PARAM_construct_size_t(OSSL_CIPHER_PARAM_IVLEN, &out->ivlen),
        OSSL_PARAM_construct_size_t(OSSL_CIPHER_PARAM_BLOCK_SIZE,
                                    &out->blocksize),
        OSSL_PARAM_construct_int(OSSL_CIPHER_PARAM_AEAD, &out->aead),
        OSSL_PARAM_construct_int(OSSL_CIPHER_PARAM_CUSTOM_IV, &out->custom_iv),
        OSSL_PARAM_construct_int(OSSL_CIPHER_PARAM_CTS, &out->cts),
        OSSL_PARAM_construct_int(OSSL_CIPHER_PARAM_TLS1_MULTIBLOCK,
                                 &out->multiblock),
        OSSL_PARAM_construct_int(OSSL_CIPHER_PARAM_HAS_RAND_KEY,
                                 &out->rand_key),
        OSSL_PARAM_construct_end()};
    return EVP_CIPHER_get_params(cipher, params);
  };
  Report mine, default_report;
  ASSERT_TRUE(report(ours.get(), &mine));
  ASSERT_TRUE(report(theirs.get(), &default_report));
  EXPECT_EQ(default_report.mode, mine.mode);
  EXPECT_EQ(default_report.keylen, mine.keylen);
  EXPECT_EQ(default_report.ivlen, mine.ivlen);
  EXPECT_EQ(default_report.blocksize, mine.blocksize);
  EXPECT_EQ(default_report.aead, mine.aead);
  EXPECT_EQ(default_report.custom_iv, mine.custom_iv);
  EXPECT_EQ(default_report.cts, mine.cts);
  EXPECT_EQ(default_report.multiblock, mine.multiblock);
  EXPECT_EQ(default_report.rand_key, mine.rand_key);
  EXPECT_EQ(EVP_CIPHER_get_flags(theirs.get()),
            EVP_CIPHER_get_flags(ours.get()));
  EXPECT_EQ(Names(EVP_CIPHER_gettable_params(theirs.get())),
            Names(EVP_CIPHER_gettable_params(ours.get())));
}

std::string CaseName(const testing::TestParamInfo<AesCase> &info) {
  std::string name = info.param.name;
  for (char &c : name) {
    if (!isalnum(static_cast<unsigned char>(c))) {
      c = '_';
    }
  }
  return name;
}

INSTANTIATE_TEST_SUITE_P(Aes, AesTest, testing::ValuesIn(kAesCases), CaseName);

// Unaligned, so ECB and CBC pad, CTR ends on a partial block, and XTS steals
// ciphertext.
constexpr char kMessage[] = "aws-lc-provider gets the GOAT";

// Padding and partial blocks agree with default in both directions.
TEST_F(ProviderTest, AesInteroperatesWithDefault) {
  const Bytes message(kMessage, kMessage + sizeof(kMessage) - 1);
  for (const char *name :
       {"AES-128-ECB", "AES-192-CBC", "AES-256-CTR", "AES-256-XTS"}) {
    SCOPED_TRACE(name);
    CipherPtr ours(EVP_CIPHER_fetch(libctx(), name, kRequireAwslc));
    CipherPtr theirs(EVP_CIPHER_fetch(libctx(), name, kRequireDefault));
    ASSERT_TRUE(ours);
    ASSERT_TRUE(theirs);
    Bytes key(EVP_CIPHER_get_key_length(ours.get()));
    std::iota(key.begin(), key.end(), 0x2a);  // XTS refuses equal halves.
    const Bytes iv(EVP_CIPHER_get_iv_length(ours.get()), 0x17);

    Bytes ciphertext, plaintext;
    ASSERT_TRUE(Crypt(ours.get(), 1, key, iv, message, 1, &ciphertext));
    ASSERT_TRUE(Crypt(theirs.get(), 0, key, iv, ciphertext, 1, &plaintext));
    EXPECT_EQ(message, plaintext);

    ASSERT_TRUE(Crypt(theirs.get(), 1, key, iv, message, 1, &ciphertext));
    ASSERT_TRUE(Crypt(ours.get(), 0, key, iv, ciphertext, 1, &plaintext));
    EXPECT_EQ(message, plaintext);
  }
  EXPECT_EQ(0ul, ERR_peek_error());
}

// AWS-LC takes one data unit per key and IV, where default would encrypt a
// second under the same tweak. The refusal leaves an in-place buffer alone. A
// new IV alone starts the next unit, which is how disk encryption walks
// sectors.
TEST_F(ProviderTest, AesXtsTakesOneDataUnitPerIv) {
  CipherPtr cipher(EVP_CIPHER_fetch(libctx(), "AES-256-XTS", kRequireAwslc));
  CipherCtxPtr ctx(EVP_CIPHER_CTX_new());
  ASSERT_TRUE(cipher);
  ASSERT_TRUE(ctx);
  const Bytes key = FromHex(kXtsKey);
  const Bytes iv = FromHex(kXtsIv);
  const Bytes unit = FromHex(kPlaintext);
  Bytes first, second;
  ASSERT_TRUE(EVP_EncryptInit_ex2(ctx.get(), cipher.get(), key.data(),
                                  iv.data(), nullptr));
  ASSERT_TRUE(Stream(ctx.get(), unit, {}, &first));

  Bytes sector = unit;
  int len = 0;
  ERR_clear_error();
  EXPECT_FALSE(EVP_EncryptUpdate(ctx.get(), sector.data(), &len, sector.data(),
                                 static_cast<int>(sector.size())));
  const std::vector<ErrorRecord> ours = ProviderErrors(DrainErrors());
  ASSERT_EQ(1u, ours.size());
  EXPECT_EQ((unsigned long)AWSLC_PROV_ERROR_REASON(
                kAwslcLibCipher, kAwslcCipherInvalidOperation),
            ours[0].reason());
  EXPECT_EQ(-1, EVP_Cipher(ctx.get(), sector.data(), sector.data(),
                           static_cast<unsigned int>(sector.size())));
  EXPECT_EQ(unit, sector);

  ASSERT_TRUE(
      EVP_EncryptInit_ex2(ctx.get(), nullptr, nullptr, iv.data(), nullptr));
  ASSERT_TRUE(Stream(ctx.get(), unit, {}, &second));
  EXPECT_EQ(first, second);
}

TEST_F(ProviderTest, AesXtsRefusesEqualKeyHalves) {
  CipherPtr cipher(EVP_CIPHER_fetch(libctx(), "AES-256-XTS", kRequireAwslc));
  CipherCtxPtr ctx(EVP_CIPHER_CTX_new());
  ASSERT_TRUE(cipher);
  ASSERT_TRUE(ctx);
  const Bytes key(64, 0x2a);
  EXPECT_FALSE(EVP_EncryptInit_ex2(ctx.get(), cipher.get(), key.data(),
                                   FromHex(kXtsIv).data(), nullptr));
  const std::vector<ErrorRecord> ours = ProviderErrors(DrainErrors());
  ASSERT_EQ(1u, ours.size());
  EXPECT_EQ((unsigned long)AWSLC_PROV_ERROR_REASON(
                kAwslcLibCipher, kAwslcCipherXtsDuplicatedKeys),
            ours[0].reason());
}

}  // namespace
}  // namespace awslc_provider_test
