// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

#include <openssl/kdf.h>

#include <vector>

#include <gtest/gtest.h>

#include <openssl/digest.h>
#include <openssl/ecdh.h>
#include <openssl/err.h>
#include <openssl/service_indicator.h>

#include "../test/test_util.h"


// NIST CAVP vectors for the ANS X9.63-2001 KDF, from
// https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/components/800-135testvectors/ansx963_2001.zip
struct X963KDFTestVector {
  const EVP_MD *(*md)();
  const char *secret;
  const char *info;
  const char *expected;
};

static const X963KDFTestVector kTestVectors[] = {
    {EVP_sha1, "fd17198b89ab39c4ab5d7cca363b82f9fd7e23c3984dc8a2",
     "856a53f3e36a26bbc5792879f307cce2",
     "6e5fad865cb4a51c95209b16df0cc490bc2c9064405c5bccd4ee4832a531fbe7"
     "f10cb79e2eab6ab1149fbd5a23cfdabc41242269c9df22f628c4424333855b64"
     "e95e2d4fb8469c669f17176c07d103376b10b384ec5763d8b8c610409f19aca8"
     "eb31f9d85cc61a8d6d4a03d03e5a506b78d6847e93d295ee548c65afedd2efec"},
    {EVP_sha224, "da67a73072d521a8272c69023573012ddf9b46bff65b3900",
     "727997aed53e78f74b1d66743a4ea4d2",
     "dfc3126c5eebf9a58d89730e8d8ff7cc772592f28c10b349b437d9d068698a22"
     "e532eae975dfaf9c5c6a9f2935eafb05353013c253444e61f07bc9ddd15948e6"
     "14bdc7e445ba3b1893f42f87f18fb352d49956009a642c362d45410b43a9ab37"
     "6e9261210739174759511d1f9e52f6ec73dfed446dbafaf7fd1a57113abc2e8d"},
    {EVP_sha256, "22518b10e70f2a3f243810ae3254139efbee04aa57c7af7d",
     "75eef81aa3041e33b80971203d2c0c52",
     "c498af77161cc59f2962b9a713e2b215152d139766ce34a776df11866a69bf2e"
     "52a13d9c7c6fc878c50c5ea0bc7b00e0da2447cfd874f6cf92f30d0097111485"
     "500c90c3af8b487872d04685d14c8d1dc8d7fa08beb0ce0ababc11f0bd496269"
     "142d43525a78e5bc79a17f59676a5706dc54d54d4d1f0bd7e386128ec26afc21"},
    {EVP_sha384, "d8554db1b392cd55c3fe957bed76af09c13ac2a9392f88f6", "",
     "671a46aada145162f8ddf1ca586a1cda"},
    {EVP_sha512,
     "00aa5bb79b33e389fa58ceadc047197f14e73712f452caa9fc4c9adb369348b8"
     "1507392f1a86ddfdb7c4ff8231c4bd0f44e44a1b55b1404747a9e2e753f55ef0"
     "5a2d",
     "e3b5b4c1b0d5cf1d2b3a2f9937895d31",
     "4463f869f3cc18769b52264b0112b5858f7ad32a5a2d96d8cffabf7fa733633d"
     "6e4dd2a599acceb3ea54a6217ce0b50eef4f6b40a5c30250a5a8eeee20800226"
     "7089dbf351f3f5022aa9638bf1ee419dea9c4ff745a25ac27bda33ca08bd56dd"
     "1a59b4106cf2dbbc0ab2aa8e2efa7b17902d34276951ceccab87f9661c3e8816"},
};

TEST(X963KDFTest, TestVectors) {
  for (const auto &t : kTestVectors) {
    SCOPED_TRACE(EVP_MD_type(t.md()));
    std::vector<uint8_t> secret, info, expected;
    ASSERT_TRUE(DecodeHex(&secret, t.secret));
    ASSERT_TRUE(DecodeHex(&info, t.info));
    ASSERT_TRUE(DecodeHex(&expected, t.expected));

    std::vector<uint8_t> out(expected.size());
    ASSERT_TRUE(X963KDF(out.data(), out.size(), t.md(), secret.data(),
                        secret.size(), info.data(), info.size()));
    EXPECT_EQ(Bytes(expected), Bytes(out));
  }
}

TEST(X963KDFTest, InvalidParameters) {
  const uint8_t secret[16] = {0};
  uint8_t out[16];

  EXPECT_FALSE(X963KDF(nullptr, sizeof(out), EVP_sha256(), secret,
                       sizeof(secret), nullptr, 0));
  EXPECT_FALSE(
      X963KDF(out, 0, EVP_sha256(), secret, sizeof(secret), nullptr, 0));
  EXPECT_FALSE(
      X963KDF(out, sizeof(out), nullptr, secret, sizeof(secret), nullptr, 0));
  EXPECT_FALSE(
      X963KDF(out, sizeof(out), EVP_sha256(), nullptr, 16, nullptr, 0));
  EXPECT_FALSE(X963KDF(out, sizeof(out), EVP_sha256(), secret, 0, nullptr, 0));
  EXPECT_FALSE(X963KDF(out, sizeof(out), EVP_sha256(), secret, sizeof(secret),
                       nullptr, 1));
  ERR_clear_error();

  EXPECT_FALSE(X963KDF(out, sizeof(out), EVP_shake128(), secret, sizeof(secret),
                       nullptr, 0));
  EXPECT_TRUE(
      ErrorEquals(ERR_get_error(), ERR_LIB_ECDH, ECDH_R_UNKNOWN_DIGEST_LENGTH));
}

#if defined(OPENSSL_64_BIT)
TEST(X963KDFTest, OutputTooLong) {
  const uint8_t secret[16] = {0};
  uint8_t out[16];

  // The length is refused before |out| is written.
  EXPECT_FALSE(X963KDF(out, size_t{UINT32_MAX} * 32, EVP_sha256(), secret,
                       sizeof(secret), nullptr, 0));
  EXPECT_TRUE(ErrorEquals(ERR_get_error(), ERR_LIB_ECDH, ERR_R_OVERFLOW));
}
#endif

#if defined(AWSLC_FIPS)
TEST(X963KDFTest, NeverApproved) {
  const uint8_t secret[32] = {0};
  uint8_t out[64];

  FIPSStatus approved = AWSLC_APPROVED;
  CALL_SERVICE_AND_CHECK_APPROVED(
      approved, ASSERT_TRUE(X963KDF(out, sizeof(out), EVP_sha256(), secret,
                                    sizeof(secret), nullptr, 0)));
  EXPECT_EQ(approved, AWSLC_NOT_APPROVED);
}
#endif
