// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

#include "test/test_fixture.h"

#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/indicator.h>
#include <openssl/kdf.h>
#include <openssl/params.h>

#include <memory>
#include <set>
#include <string>
#include <vector>

#include "boundary.h"

namespace awslc_provider_test {
namespace {

// RFC 4231, test case 2, with SHA-256.
constexpr char kKey[] = "Jefe";
constexpr char kMessage[] = "what do ya want for nothing?";
constexpr char kMac[] =
    "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843";

// The reason AWS-LC raises.
constexpr int kAwslcHmacUnsupportedDigest = 106;
constexpr int kAwslcLibCipher = 30;
constexpr int kAwslcInvalidOperation = 112;

struct MacCtxDeleter {
  void operator()(EVP_MAC_CTX *ctx) const { EVP_MAC_CTX_free(ctx); }
};
using MacCtxPtr = std::unique_ptr<EVP_MAC_CTX, MacCtxDeleter>;

// A lone digest param. |name| must outlive it.
struct DigestParam {
  explicit DigestParam(const char *name)
      : params{OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST,
                                                const_cast<char *>(name), 0),
               OSSL_PARAM_construct_end()} {}
  OSSL_PARAM params[2];
};

class HmacTest : public ProviderTest {
 protected:
  void SetUp() override {
    ProviderTest::SetUp();
    key_.assign(kKey, kKey + sizeof(kKey) - 1);
    message_.assign(kMessage, kMessage + sizeof(kMessage) - 1);
    mac_ = FromHex(kMac);
  }

  MacCtxPtr NewCtx(const char *propq) {
    EVP_MAC *mac = EVP_MAC_fetch(libctx(), "HMAC", propq);
    MacCtxPtr ctx(mac == nullptr ? nullptr : EVP_MAC_CTX_new(mac));
    EVP_MAC_free(mac);
    return ctx;
  }

  // An awslc context keyed with |key_| under SHA-256.
  MacCtxPtr NewKeyedCtx() {
    MacCtxPtr ctx = NewCtx(kRequireAwslc);
    if (!ctx || !EVP_MAC_init(ctx.get(), key_.data(), key_.size(),
                              DigestParam("SHA2-256").params)) {
      return nullptr;
    }
    return ctx;
  }

  // The rest of a started MAC, or empty on failure. Splits its input.
  static Bytes Finish(EVP_MAC_CTX *ctx, const Bytes &input) {
    const size_t split = input.size() / 3;
    Bytes out(EVP_MAX_MD_SIZE);
    size_t len = 0;
    if (!EVP_MAC_update(ctx, DataOrNull(input), split) ||
        !EVP_MAC_update(ctx, DataOrNull(input) + split, input.size() - split) ||
        !EVP_MAC_final(ctx, out.data(), &len, out.size())) {
      return {};
    }
    out.resize(len);
    return out;
  }

  Bytes key_, message_, mac_;
};

TEST_F(HmacTest, AgreesWithDefault) {
  struct {
    const char *digest;
    size_t key_len;
    size_t message_len;
  } const kCases[] = {
      {"SHA2-256", 32, 100},
      {"sha1", 0, 100},
      // Longer than a block, so hashed down first.
      {"SHA3-512", 100, 0},
  };
  for (const auto &test : kCases) {
    SCOPED_TRACE(test.digest);
    // Never NULL, which would be a missing key.
    Bytes key(test.key_len + 1, 0x2a);
    const Bytes message(test.message_len, 0x5c);
    Bytes macs[2];
    size_t sizes[2][2];
    int i = 0;
    for (const char *propq : {kRequireDefault, kRequireAwslc}) {
      MacCtxPtr ctx = NewCtx(propq);
      ASSERT_TRUE(ctx);
      ASSERT_TRUE(
          EVP_MAC_CTX_set_params(ctx.get(), DigestParam(test.digest).params));
      ASSERT_TRUE(EVP_MAC_init(ctx.get(), key.data(), test.key_len, nullptr));
      sizes[i][0] = EVP_MAC_CTX_get_mac_size(ctx.get());
      sizes[i][1] = EVP_MAC_CTX_get_block_size(ctx.get());
      macs[i] = Finish(ctx.get(), message);
      i++;
    }
    EXPECT_EQ(sizes[0][0], sizes[1][0]);
    EXPECT_EQ(sizes[0][1], sizes[1][1]);
    ASSERT_FALSE(macs[0].empty());
    EXPECT_EQ(macs[0], macs[1]);
  }
  EXPECT_EQ(0ul, ERR_peek_error());
}

TEST_F(HmacTest, DeclaresParams) {
  MacCtxPtr ctx = NewCtx(kRequireAwslc);
  ASSERT_TRUE(ctx);
  EXPECT_EQ(
      (std::set<std::string>{OSSL_MAC_PARAM_SIZE, OSSL_MAC_PARAM_BLOCK_SIZE,
                             OSSL_MAC_PARAM_FIPS_APPROVED_INDICATOR}),
      Names(EVP_MAC_CTX_gettable_params(ctx.get())));
  EXPECT_EQ((std::set<std::string>{OSSL_MAC_PARAM_DIGEST, OSSL_MAC_PARAM_KEY,
                                   OSSL_MAC_PARAM_TLS_DATA_SIZE}),
            Names(EVP_MAC_CTX_settable_params(ctx.get())));
}

// AWS-LC would read the first NULL key as the empty key.
TEST_F(HmacTest, RestartsWithTheKeyAlreadySet) {
  MacCtxPtr ctx = NewCtx(kRequireAwslc);
  ASSERT_TRUE(ctx);
  EXPECT_FALSE(
      EVP_MAC_init(ctx.get(), nullptr, 0, DigestParam("SHA2-256").params));

  ASSERT_TRUE(EVP_MAC_init(ctx.get(), key_.data(), key_.size(), nullptr));
  EXPECT_EQ(mac_, Finish(ctx.get(), message_));
  ASSERT_TRUE(EVP_MAC_init(ctx.get(), nullptr, 0, nullptr));
  ASSERT_TRUE(EVP_MAC_update(ctx.get(), key_.data(), key_.size()));
  ASSERT_TRUE(
      EVP_MAC_init(ctx.get(), nullptr, 0, DigestParam("SHA256").params));
  EXPECT_EQ(mac_, Finish(ctx.get(), message_));
}

// AWS-LC keeps only the key as hashed for one digest, so neither a restart nor
// the MAC in progress can go on under another.
TEST_F(HmacTest, DigestChangeNeedsAKey) {
  MacCtxPtr ctx = NewKeyedCtx();
  ASSERT_TRUE(ctx);
  const DigestParam sha512("SHA2-512");
  ASSERT_TRUE(EVP_MAC_CTX_set_params(ctx.get(), sha512.params));
  EXPECT_FALSE(EVP_MAC_update(ctx.get(), message_.data(), message_.size()));
  unsigned char out[EVP_MAX_MD_SIZE];
  EXPECT_FALSE(EVP_MAC_final(ctx.get(), out, nullptr, sizeof(out)));
  EXPECT_FALSE(EVP_MAC_init(ctx.get(), nullptr, 0, nullptr));
  const std::vector<ErrorRecord> ours = ProviderErrors(DrainErrors());
  ASSERT_EQ(3u, ours.size());
  for (const ErrorRecord &record : ours) {
    EXPECT_EQ((unsigned long)AWSLC_PROV_R_INVALID_PARAMETER, record.reason());
    EXPECT_EQ(OSSL_MAC_PARAM_KEY, record.data);
  }

  ASSERT_TRUE(EVP_MAC_init(ctx.get(), key_.data(), key_.size(), nullptr));
  EXPECT_EQ(64u, Finish(ctx.get(), message_).size());
}

// An empty key replaces the key already set, whether positional or as a param
// without data.
TEST_F(HmacTest, EmptyKeyIsNotAMissingKey) {
  MacCtxPtr reference = NewCtx(kRequireDefault);
  ASSERT_TRUE(reference);
  ASSERT_TRUE(EVP_MAC_init(reference.get(), key_.data(), 0,
                           DigestParam("SHA2-256").params));
  const Bytes expected = Finish(reference.get(), message_);
  ASSERT_FALSE(expected.empty());

  MacCtxPtr ctx = NewKeyedCtx();
  ASSERT_TRUE(ctx);
  ASSERT_TRUE(EVP_MAC_init(ctx.get(), key_.data(), 0, nullptr));
  EXPECT_EQ(expected, Finish(ctx.get(), message_));

  ctx = NewKeyedCtx();
  ASSERT_TRUE(ctx);
  const OSSL_PARAM params[] = {
      OSSL_PARAM_construct_octet_string(OSSL_MAC_PARAM_KEY, nullptr, 0),
      OSSL_PARAM_construct_end()};
  ASSERT_TRUE(EVP_MAC_init(ctx.get(), nullptr, 0, params));
  EXPECT_EQ(expected, Finish(ctx.get(), message_));
}

// The sequence of a libssl session ticket callback, which sets both params and
// leaves libssl to update without an init.
TEST_F(HmacTest, KeyParamStartsAMac) {
  MacCtxPtr ctx = NewCtx(kRequireAwslc);
  ASSERT_TRUE(ctx);
  const OSSL_PARAM params[] = {
      OSSL_PARAM_construct_octet_string(OSSL_MAC_PARAM_KEY, key_.data(),
                                        key_.size()),
      DigestParam("SHA2-256").params[0], OSSL_PARAM_construct_end()};
  ASSERT_TRUE(EVP_MAC_CTX_set_params(ctx.get(), params));
  EXPECT_EQ(mac_, Finish(ctx.get(), message_));
}

TEST_F(HmacTest, DuplicatesMidStream) {
  MacCtxPtr ctx = NewKeyedCtx();
  ASSERT_TRUE(ctx);
  ASSERT_TRUE(EVP_MAC_update(ctx.get(), message_.data(), 7));
  MacCtxPtr copy(EVP_MAC_CTX_dup(ctx.get()));
  ASSERT_TRUE(copy);
  const Bytes rest(message_.begin() + 7, message_.end());
  EXPECT_EQ(mac_, Finish(ctx.get(), rest));
  EXPECT_EQ(mac_, Finish(copy.get(), rest));
  ASSERT_TRUE(EVP_MAC_init(copy.get(), nullptr, 0, nullptr));
  EXPECT_EQ(mac_, Finish(copy.get(), message_));
}

// On a context already keyed under SHA-256, which neither may fall back to.
TEST_F(HmacTest, RefusesDigestsAwslcHmacLacks) {
  struct {
    const char *digest;
    unsigned long reason;
  } const kCases[] = {
      // AWS-LC has the digest, but not for HMAC.
      {"SHAKE-128",
       AWSLC_PROV_ERROR_REASON(kAwslcLibHmac, kAwslcHmacUnsupportedDigest)},
      {"BLAKE2B-512", AWSLC_PROV_R_INVALID_PARAMETER},
  };
  for (const auto &test : kCases) {
    SCOPED_TRACE(test.digest);
    MacCtxPtr ctx = NewKeyedCtx();
    ASSERT_TRUE(ctx);
    EXPECT_FALSE(EVP_MAC_init(ctx.get(), key_.data(), key_.size(),
                              DigestParam(test.digest).params));
    const std::vector<ErrorRecord> ours = ProviderErrors(DrainErrors());
    ASSERT_EQ(1u, ours.size());
    EXPECT_EQ(test.reason, ours[0].reason());
  }
}

// HMAC_Final is where AWS-LC decides approval.
TEST_F(HmacTest, ReportsFipsVerdictAtFinal) {
  MacCtxPtr ctx = NewKeyedCtx();
  ASSERT_TRUE(ctx);
  UnapprovedCallCounter unapproved(libctx());
  EXPECT_EQ(mac_, Finish(ctx.get(), message_));
  EXPECT_EQ(kFipsBuild, FipsIndicator(ctx.get()));
  EXPECT_EQ(0, unapproved.count());

  const DigestParam md5("MD5");
  ASSERT_TRUE(EVP_MAC_init(ctx.get(), key_.data(), key_.size(), md5.params));
  EXPECT_FALSE(Finish(ctx.get(), message_).empty());
  EXPECT_EQ(0, FipsIndicator(ctx.get()));
  EXPECT_EQ(kFipsBuild, unapproved.count());
}

// default's KBKDF finds its MAC through the caller's property query, so
// requiring awslc proves which HMAC it ran on.
TEST_F(HmacTest, ServesDefaultKbkdf) {
  EVP_KDF *kdf = EVP_KDF_fetch(libctx(), "KBKDF", kRequireDefault);
  ASSERT_NE(nullptr, kdf);
  Bytes derived[2];
  int i = 0;
  for (const char *propq : {kRequireDefault, kRequireAwslc}) {
    EVP_KDF_CTX *ctx = EVP_KDF_CTX_new(kdf);
    const OSSL_PARAM params[] = {
        OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_MAC,
                                         const_cast<char *>("HMAC"), 0),
        OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST,
                                         const_cast<char *>("SHA2-256"), 0),
        OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_PROPERTIES,
                                         const_cast<char *>(propq), 0),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, key_.data(),
                                          key_.size()),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO, message_.data(),
                                          message_.size()),
        OSSL_PARAM_construct_end()};
    // More than one MAC's worth, so KBKDF duplicates the keyed context.
    derived[i].resize(80);
    EXPECT_TRUE(
        EVP_KDF_derive(ctx, derived[i].data(), derived[i].size(), params))
        << propq;
    EVP_KDF_CTX_free(ctx);
    i++;
  }
  EVP_KDF_free(kdf);
  EXPECT_EQ(derived[0], derived[1]);
}

// libssl's record MAC: default's EVP_PKEY wrapper around the preferred HMAC.
// For a received CBC record without encrypt-then-MAC it copies a keyed context,
// sets the record's length, and passes the data with its MAC and padding behind
// it.
TEST_F(HmacTest, MacsTlsRecordsThroughDefaultPkeyWrapper) {
  Bytes header(13, 0x17), record(320, 0x2b);
  const size_t kDataLen = 100;
  auto mac_record = [&](const char *propq, const char *digest,
                        size_t record_len) -> Bytes {
    PkeyPtr pkey(EVP_PKEY_new_raw_private_key_ex(libctx(), "HMAC", propq,
                                                 key_.data(), key_.size()));
    MdCtxPtr keyed(EVP_MD_CTX_new()), ctx(EVP_MD_CTX_new());
    const OSSL_PARAM params[] = {
        OSSL_PARAM_construct_size_t(OSSL_MAC_PARAM_TLS_DATA_SIZE, &record_len),
        OSSL_PARAM_construct_end()};
    Bytes out(EVP_MAX_MD_SIZE);
    size_t len = out.size();
    ERR_clear_error();
    if (!pkey || !keyed || !ctx ||
        !EVP_DigestSignInit_ex(keyed.get(), nullptr, digest, libctx(), propq,
                               pkey.get(), nullptr) ||
        !EVP_MD_CTX_copy(ctx.get(), keyed.get()) ||
        !EVP_PKEY_CTX_set_params(EVP_MD_CTX_get_pkey_ctx(ctx.get()), params) ||
        !EVP_DigestSignUpdate(ctx.get(), header.data(), header.size()) ||
        !EVP_DigestSignUpdate(ctx.get(), record.data(), kDataLen) ||
        !EVP_DigestSignFinal(ctx.get(), out.data(), &len)) {
      return {};
    }
    out.resize(len);
    return out;
  };
  for (const char *digest : {"SHA1", "SHA2-256", "SHA2-384"}) {
    SCOPED_TRACE(digest);
    const Bytes expected = mac_record(kRequireDefault, digest, 0);
    ASSERT_FALSE(expected.empty());
    EXPECT_EQ(expected, mac_record(kPreferAwslc, digest, record.size()));
  }
  // No TLS suite has this MAC, and only AWS-LC refuses it here.
  EXPECT_TRUE(mac_record(kPreferAwslc, "SHA2-512", record.size()).empty());
  const std::vector<ErrorRecord> ours = ProviderErrors(DrainErrors());
  ASSERT_EQ(1u, ours.size());
  EXPECT_EQ(AWSLC_PROV_ERROR_REASON(kAwslcLibCipher, kAwslcInvalidOperation),
            ours[0].reason());
}

// AWS-LC computes this HMAC outside its FIPS module.
TEST_F(HmacTest, TlsRecordMacIsUnapproved) {
  size_t record_len = 64;
  const OSSL_PARAM params[] = {
      OSSL_PARAM_construct_size_t(OSSL_MAC_PARAM_TLS_DATA_SIZE, &record_len),
      OSSL_PARAM_construct_end()};
  MacCtxPtr ctx = NewKeyedCtx();
  ASSERT_TRUE(ctx);
  ASSERT_TRUE(EVP_MAC_CTX_set_params(ctx.get(), params));
  const Bytes header(13), record(record_len);
  Bytes out(EVP_MAX_MD_SIZE);
  size_t len = 0;
  ASSERT_TRUE(EVP_MAC_update(ctx.get(), header.data(), header.size()));
  EXPECT_FALSE(EVP_MAC_final(ctx.get(), out.data(), &len, out.size()));
  ERR_clear_error();
  ASSERT_TRUE(EVP_MAC_update(ctx.get(), record.data(), 16));
  EXPECT_TRUE(EVP_MAC_final(ctx.get(), out.data(), &len, out.size()));
  EXPECT_EQ(0, FipsIndicator(ctx.get()));
}

}  // namespace
}  // namespace awslc_provider_test
