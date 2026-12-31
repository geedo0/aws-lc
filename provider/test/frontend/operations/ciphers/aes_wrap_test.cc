// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

#include "test/frontend/operations/ciphers/ciphers_test.h"

#include <openssl/core_names.h>
#include <openssl/evp.h>

#include <cctype>
#include <numeric>
#include <set>
#include <string>

#include "boundary.h"

namespace awslc_provider_test {
namespace {

// Asks for the output size, as CMS does, then wraps or unwraps |in|. Fails when
// the operation writes more than the size it reported.
bool Wrap(EVP_CIPHER_CTX *ctx, const Bytes &in, Bytes *out,
          size_t *reported = nullptr) {
  int size = 0;
  int len = 0;
  int final_len = 0;
  if (!EVP_CipherUpdate(ctx, nullptr, &size, in.data(),
                        static_cast<int>(in.size()))) {
    return false;
  }
  if (reported != nullptr) {
    *reported = size;
  }
  out->assign(size, 0xa5);
  if (!EVP_CipherUpdate(ctx, out->data(), &len, in.data(),
                        static_cast<int>(in.size())) ||
      len > size || !EVP_CipherFinal_ex(ctx, out->data() + len, &final_len)) {
    return false;
  }
  out->resize(len + final_len);
  return true;
}

class AesWrapTest : public ProviderTest {
 protected:
  void Fetch(const char *name) {
    ours_.reset(EVP_CIPHER_fetch(libctx(), name, kRequireAwslc));
    theirs_.reset(EVP_CIPHER_fetch(libctx(), name, kRequireDefault));
    ASSERT_TRUE(ours_);
    ASSERT_TRUE(theirs_);
    kek_.resize(EVP_CIPHER_get_key_length(ours_.get()));
    std::iota(kek_.begin(), kek_.end(), 0);
    // Only the padded variants, with their 4-byte IV, take a length off the
    // 8-byte grid.
    secret_.assign(EVP_CIPHER_get_iv_length(ours_.get()) == 4 ? 20 : 24, 0x5c);
  }

  CipherCtxPtr Init(EVP_CIPHER *cipher, int encrypt, const Bytes &iv = {}) {
    CipherCtxPtr ctx(EVP_CIPHER_CTX_new());
    if (!ctx || !EVP_CipherInit_ex2(ctx.get(), cipher, kek_.data(),
                                    DataOrNull(iv), encrypt, nullptr)) {
      return nullptr;
    }
    return ctx;
  }

  CipherPtr ours_, theirs_;
  Bytes kek_, secret_;
};

class AesWrapVariantTest : public AesWrapTest,
                           public ::testing::WithParamInterface<const char *> {
 protected:
  void SetUp() override {
    AesWrapTest::SetUp();
    ASSERT_NO_FATAL_FAILURE(Fetch(GetParam()));
  }
};

TEST_P(AesWrapVariantTest, InteroperatesWithDefault) {
  CipherCtxPtr our_wrap = Init(ours_.get(), 1);
  CipherCtxPtr our_unwrap = Init(ours_.get(), 0);
  CipherCtxPtr their_wrap = Init(theirs_.get(), 1);
  CipherCtxPtr their_unwrap = Init(theirs_.get(), 0);
  ASSERT_TRUE(our_wrap);
  ASSERT_TRUE(our_unwrap);
  ASSERT_TRUE(their_wrap);
  ASSERT_TRUE(their_unwrap);
  // The name decides the padding, whatever a caller sets.
  ASSERT_TRUE(EVP_CIPHER_CTX_set_padding(our_wrap.get(), 0));

  Bytes wrapped, unwrapped;
  size_t our_size = 0, their_size = 0;
  ASSERT_TRUE(Wrap(our_wrap.get(), secret_, &wrapped, &our_size));
  ASSERT_TRUE(Wrap(their_unwrap.get(), wrapped, &unwrapped, &their_size));
  EXPECT_EQ(secret_, unwrapped);
  EXPECT_EQ(wrapped.size(), our_size);

  size_t our_unwrap_size = 0, their_wrap_size = 0;
  ASSERT_TRUE(Wrap(their_wrap.get(), secret_, &wrapped, &their_wrap_size));
  ASSERT_TRUE(Wrap(our_unwrap.get(), wrapped, &unwrapped, &our_unwrap_size));
  EXPECT_EQ(secret_, unwrapped);
  EXPECT_EQ(their_wrap_size, our_size);
  EXPECT_EQ(their_size, our_unwrap_size);
  EXPECT_EQ(0ul, ERR_peek_error());
}

// EVP_CIPHER_get_flags carries the mode, custom IV, AEAD, and custom cipher
// bits, the last of which says whether there is a CIPHER slot.
TEST_P(AesWrapVariantTest, ReportsParametersLikeDefault) {
  EXPECT_EQ(EVP_CIPHER_get_flags(theirs_.get()),
            EVP_CIPHER_get_flags(ours_.get()));
  EXPECT_EQ(EVP_CIPHER_get_key_length(theirs_.get()),
            EVP_CIPHER_get_key_length(ours_.get()));
  EXPECT_EQ(EVP_CIPHER_get_iv_length(theirs_.get()),
            EVP_CIPHER_get_iv_length(ours_.get()));
  EXPECT_EQ(EVP_CIPHER_get_block_size(theirs_.get()),
            EVP_CIPHER_get_block_size(ours_.get()));
  EXPECT_EQ((std::set<std::string>{OSSL_CIPHER_PARAM_KEYLEN}),
            Names(EVP_CIPHER_settable_ctx_params(ours_.get())));

  CipherCtxPtr our_ctx = Init(ours_.get(), 1);
  CipherCtxPtr their_ctx = Init(theirs_.get(), 1);
  ASSERT_TRUE(our_ctx);
  ASSERT_TRUE(their_ctx);
  unsigned our_padding = 2, their_padding = 3;
  OSSL_PARAM our_params[] = {
      OSSL_PARAM_uint(OSSL_CIPHER_PARAM_PADDING, &our_padding), OSSL_PARAM_END};
  OSSL_PARAM their_params[] = {
      OSSL_PARAM_uint(OSSL_CIPHER_PARAM_PADDING, &their_padding),
      OSSL_PARAM_END};
  ASSERT_TRUE(EVP_CIPHER_CTX_get_params(our_ctx.get(), our_params));
  ASSERT_TRUE(EVP_CIPHER_CTX_get_params(their_ctx.get(), their_params));
  EXPECT_EQ(their_padding, our_padding);
}

// AWS-LC unwraps before it checks integrity, so a failure must wipe what it
// wrote. It queues no error of its own.
TEST_P(AesWrapVariantTest, WithholdsPlaintextThatFailsIntegrity) {
  CipherCtxPtr wrap = Init(ours_.get(), 1);
  CipherCtxPtr unwrap = Init(ours_.get(), 0);
  ASSERT_TRUE(wrap);
  ASSERT_TRUE(unwrap);
  Bytes wrapped;
  ASSERT_TRUE(Wrap(wrap.get(), secret_, &wrapped));
  wrapped.back() ^= 1;

  Bytes out(wrapped.size() - 8, 0xa5);
  int len = 0;
  ERR_clear_error();
  EXPECT_FALSE(EVP_DecryptUpdate(unwrap.get(), out.data(), &len, wrapped.data(),
                                 static_cast<int>(wrapped.size())));
  EXPECT_EQ(Bytes(out.size(), 0), out);
  const std::vector<ErrorRecord> ours = ProviderErrors(DrainErrors());
  ASSERT_EQ(1u, ours.size());
  EXPECT_EQ((unsigned long)AWSLC_PROV_R_BACKEND_ERROR, ours[0].reason());
  EXPECT_EQ(GetParam(), ours[0].data);
}

// Update is the whole operation, so AWS-LC's verdict is there and not at final.
TEST_P(AesWrapVariantTest, ReportsFipsIndicator) {
  CipherPtr fips(
      EVP_CIPHER_fetch(libctx(), GetParam(), "provider=awslc,fips=yes"));
  EXPECT_EQ(kFipsBuild, fips != nullptr);
  UnapprovedCallCounter unapproved(libctx());
  CipherCtxPtr wrap = Init(ours_.get(), 1);
  CipherCtxPtr unwrap = Init(ours_.get(), 0);
  ASSERT_TRUE(wrap);
  ASSERT_TRUE(unwrap);
  Bytes wrapped, unwrapped;
  ASSERT_TRUE(Wrap(wrap.get(), secret_, &wrapped));
  ASSERT_TRUE(Wrap(unwrap.get(), wrapped, &unwrapped));
  EXPECT_EQ(kFipsBuild, FipsIndicator(wrap.get()));
  EXPECT_EQ(kFipsBuild, FipsIndicator(unwrap.get()));
  EXPECT_EQ(0, unapproved.count());
}

std::string CaseName(const testing::TestParamInfo<const char *> &info) {
  return TestName(info.param);
}

INSTANTIATE_TEST_SUITE_P(Aes, AesWrapVariantTest,
                         testing::Values("AES-128-WRAP", "AES-192-WRAP",
                                         "AES-256-WRAP", "AES-128-WRAP-PAD",
                                         "AES-192-WRAP-PAD",
                                         "AES-256-WRAP-PAD"),
                         CaseName);

// A size query never reaches AWS-LC, and must not promise output for a length
// that the call after it refuses.
TEST_F(AesWrapTest, SizeQueryRefusesWhatAwslcRefuses) {
  const struct {
    const char *name;
    int encrypt;
    int len;
    bool accepted;
  } kCases[] = {
      {"AES-128-WRAP", 1, 8, false},     {"AES-128-WRAP", 1, 16, true},
      {"AES-128-WRAP", 1, 20, false},    {"AES-128-WRAP", 0, 16, false},
      {"AES-128-WRAP", 0, 24, true},     {"AES-128-WRAP-PAD", 1, 1, true},
      {"AES-128-WRAP-PAD", 0, 8, false}, {"AES-128-WRAP-PAD", 0, 16, true},
      {"AES-128-WRAP-PAD", 0, 20, false}};
  for (const auto &c : kCases) {
    SCOPED_TRACE(std::string(c.name) + (c.encrypt ? " wraps " : " unwraps ") +
                 std::to_string(c.len));
    ASSERT_NO_FATAL_FAILURE(Fetch(c.name));
    CipherCtxPtr ctx = Init(ours_.get(), c.encrypt);
    ASSERT_TRUE(ctx);
    const Bytes in(c.len, 0x5c);
    Bytes out(c.len + 16);
    int len = 0;
    EXPECT_EQ(c.accepted,
              EVP_CipherUpdate(ctx.get(), nullptr, &len, in.data(), c.len));
    // What is unwrapped here was never wrapped, so AWS-LC refuses that anyway.
    EXPECT_EQ(c.accepted && c.encrypt,
              EVP_CipherUpdate(ctx.get(), out.data(), &len, in.data(), c.len));
  }
  ERR_clear_error();
}

// A caller's IV reaches AWS-LC, survives a key set after it and a copy, and
// reads back.
TEST_F(AesWrapTest, HonorsCustomIv) {
  ASSERT_NO_FATAL_FAILURE(Fetch("AES-128-WRAP"));
  const Bytes iv = {0, 1, 2, 3, 4, 5, 6, 7};
  CipherCtxPtr ctx(EVP_CIPHER_CTX_new());
  CipherCtxPtr copy(EVP_CIPHER_CTX_new());
  ASSERT_TRUE(ctx);
  ASSERT_TRUE(copy);
  ASSERT_TRUE(
      EVP_EncryptInit_ex2(ctx.get(), ours_.get(), nullptr, iv.data(), nullptr));
  ASSERT_TRUE(
      EVP_EncryptInit_ex2(ctx.get(), nullptr, kek_.data(), nullptr, nullptr));
  ASSERT_TRUE(EVP_CIPHER_CTX_copy(copy.get(), ctx.get()));
  Bytes original(iv.size()), updated(iv.size());
  ASSERT_TRUE(EVP_CIPHER_CTX_get_original_iv(copy.get(), original.data(),
                                             original.size()));
  ASSERT_TRUE(EVP_CIPHER_CTX_get_updated_iv(copy.get(), updated.data(),
                                            updated.size()));
  EXPECT_EQ(iv, original);
  EXPECT_EQ(iv, updated);

  Bytes wrapped, unwrapped;
  ASSERT_TRUE(Wrap(copy.get(), secret_, &wrapped));
  CipherCtxPtr same_iv = Init(theirs_.get(), 0, iv);
  CipherCtxPtr default_iv = Init(theirs_.get(), 0);
  ASSERT_TRUE(same_iv);
  ASSERT_TRUE(default_iv);
  ASSERT_TRUE(Wrap(same_iv.get(), wrapped, &unwrapped));
  EXPECT_EQ(secret_, unwrapped);
  EXPECT_FALSE(Wrap(default_iv.get(), wrapped, &unwrapped));
}

// AWS-LC's padded functions take no IV, so only RFC 5649's constant is accepted
// and any other is refused rather than dropped.
TEST_F(AesWrapTest, RefusesPaddedIvAwslcCannotUse) {
  ASSERT_NO_FATAL_FAILURE(Fetch("AES-128-WRAP-PAD"));
  const Bytes standard = {0xa6, 0x59, 0x59, 0xa6};
  const Bytes other = {0, 1, 2, 3};
  EXPECT_TRUE(Init(ours_.get(), 1, standard));
  ERR_clear_error();
  EXPECT_FALSE(Init(ours_.get(), 1, other));
  const std::vector<ErrorRecord> ours = ProviderErrors(DrainErrors());
  ASSERT_EQ(1u, ours.size());
  EXPECT_EQ((unsigned long)AWSLC_PROV_R_INVALID_PARAMETER, ours[0].reason());
  EXPECT_EQ(OSSL_CIPHER_PARAM_IV, ours[0].data);
}

}  // namespace
}  // namespace awslc_provider_test
