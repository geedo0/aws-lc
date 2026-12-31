// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

// The AEAD rows, and the slots they share.

#include "test/frontend/operations/ciphers/ciphers_test.h"

#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <openssl/provider.h>

#include <cctype>
#include <functional>
#include <set>
#include <string>
#include <vector>

#include "boundary.h"

namespace awslc_provider_test {
namespace {

// Test cases 4, 10, and 16 of the GCM specification.
constexpr char kPlaintext[] =
    "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
    "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39";
constexpr char kAad[] = "feedfacedeadbeeffeedfacedeadbeefabaddad2";
constexpr char kIv[] = "cafebabefacedbaddecaf888";

struct AeadCase {
  const char *name;
  const char *key;
  const char *ciphertext;
  const char *tag;
};

constexpr AeadCase kAeadCases[] = {
    {"AES-128-GCM", "feffe9928665731c6d6a8f9467308308",
     "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e"
     "21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091",
     "5bc94fbc3221a5db94fae95ae7121a47"},
    {"AES-192-GCM", "feffe9928665731c6d6a8f9467308308feffe9928665731c",
     "3980ca0b3c00e841eb06fac4872a2757859e1ceaa6efd984628593b40ca1e19c"
     "7d773d00c144c525ac619d18c84a3f4718e2448b2fe324d9ccda2710",
     "2519498e80f1478f37ba55bd6d27618c"},
    {"AES-256-GCM",
     "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308",
     "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa"
     "8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662",
     "76fc6ece0f4e1768cddf8853bb2d551b"},
    // The same inputs through OpenSSL's default provider.
    {"ChaCha20-Poly1305",
     "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308",
     "6834e787fe25a598328b7ac40c469ea40659e712826ba404c453a1559c1eedae"
     "8468004da4b2616a9198e9a6f91b7bea87ce25ff0d9b4bafa2de6df7",
     "bdb102e78896bad3810acd501d8ccf1e"},
};

// The reason AWS-LC raises.
constexpr int kAwslcCipherInputNotInitialized = 108;

unsigned long CipherReason(int reason) {
  return AWSLC_PROV_ERROR_REASON(kAwslcLibCipher, reason);
}

// Starts a message, sending the IV length first as libssl does. |taglen| of 0
// leaves the cipher's own.
CipherCtxPtr Start(EVP_CIPHER *cipher, int encrypt, const Bytes &key,
                   const Bytes &iv, size_t taglen = 0) {
  CipherCtxPtr ctx(EVP_CIPHER_CTX_new());
  if (!ctx ||
      !EVP_CipherInit_ex2(ctx.get(), cipher, nullptr, nullptr, encrypt,
                          nullptr) ||
      (!iv.empty() &&
       EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_AEAD_SET_IVLEN,
                           static_cast<int>(iv.size()), nullptr) <= 0) ||
      (taglen != 0 &&
       EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_AEAD_SET_TAG,
                           static_cast<int>(taglen), nullptr) <= 0) ||
      !EVP_CipherInit_ex2(ctx.get(), nullptr, DataOrNull(key), DataOrNull(iv),
                          encrypt, nullptr)) {
    return nullptr;
  }
  return ctx;
}

// Declares the length of the text to come, which CCM wants before any
// additional data.
bool DeclareLength(EVP_CIPHER_CTX *ctx, size_t len) {
  int written = 0;
  return EVP_CipherUpdate(ctx, nullptr, &written, nullptr,
                          static_cast<int>(len));
}

bool AddAad(EVP_CIPHER_CTX *ctx, const Bytes &aad) {
  int len = 0;
  return EVP_CipherUpdate(ctx, nullptr, &len, aad.data(),
                          static_cast<int>(aad.size()));
}

bool SetTag(EVP_CIPHER_CTX *ctx, const Bytes &tag) {
  return EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG,
                             static_cast<int>(tag.size()),
                             const_cast<unsigned char *>(tag.data())) > 0;
}

bool GetTag(EVP_CIPHER_CTX *ctx, Bytes *tag, size_t len = 16) {
  tag->assign(len, 0);
  return EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, static_cast<int>(len),
                             tag->data()) > 0;
}

bool GetIv(EVP_CIPHER_CTX *ctx, Bytes *iv) {
  iv->assign(EVP_CIPHER_CTX_get_iv_length(ctx), 0);
  return EVP_CIPHER_CTX_get_original_iv(ctx, iv->data(), iv->size());
}

bool GetUpdatedIv(EVP_CIPHER_CTX *ctx, Bytes *iv) {
  iv->assign(EVP_CIPHER_CTX_get_iv_length(ctx), 0);
  return EVP_CIPHER_CTX_get_updated_iv(ctx, iv->data(), iv->size());
}

int IvGenerated(EVP_CIPHER_CTX *ctx) {
  unsigned int generated = 2;
  OSSL_PARAM params[] = {OSSL_PARAM_construct_uint(
                             OSSL_CIPHER_PARAM_AEAD_IV_GENERATED, &generated),
                         OSSL_PARAM_construct_end()};
  return EVP_CIPHER_CTX_get_params(ctx, params) ? static_cast<int>(generated)
                                                : -1;
}

class AeadTest : public ProviderTest {
 protected:
  void SetUp() override {
    ProviderTest::SetUp();
    ours_ = Fetch("AES-256-GCM", kRequireAwslc);
    theirs_ = Fetch("AES-256-GCM", kRequireDefault);
    ASSERT_TRUE(ours_);
    ASSERT_TRUE(theirs_);
  }

  CipherPtr Fetch(const char *name, const char *propq) {
    return CipherPtr(EVP_CIPHER_fetch(libctx(), name, propq));
  }

  CipherPtr ours_, theirs_;
  const Bytes key_ = Bytes(32, 0x2a);
  const Bytes iv_ = FromHex(kIv);
  const Bytes aad_ = FromHex(kAad);
  const Bytes plaintext_ = FromHex(kPlaintext);
};

class AeadRowTest : public AeadTest,
                    public ::testing::WithParamInterface<AeadCase> {};

// Each row is bound to the AWS-LC cipher it names.
TEST_P(AeadRowTest, EncryptsAndDecryptsKnownAnswer) {
  CipherPtr cipher = Fetch(GetParam().name, kRequireAwslc);
  ASSERT_TRUE(cipher);
  const Bytes key = FromHex(GetParam().key);
  const std::vector<size_t> chunks = {1, 0, 18};
  Bytes out, tag;

  CipherCtxPtr ctx = Start(cipher.get(), 1, key, iv_);
  ASSERT_TRUE(ctx);
  ASSERT_TRUE(AddAad(ctx.get(), aad_));
  ASSERT_TRUE(Stream(ctx.get(), plaintext_, chunks, &out));
  ASSERT_TRUE(GetTag(ctx.get(), &tag));
  EXPECT_EQ(FromHex(GetParam().ciphertext), out);
  EXPECT_EQ(FromHex(GetParam().tag), tag);

  ctx = Start(cipher.get(), 0, key, iv_);
  ASSERT_TRUE(ctx);
  ASSERT_TRUE(AddAad(ctx.get(), aad_));
  ASSERT_TRUE(SetTag(ctx.get(), tag));
  ASSERT_TRUE(Stream(ctx.get(), FromHex(GetParam().ciphertext), chunks, &out));
  EXPECT_EQ(plaintext_, out);
  EXPECT_EQ(0ul, ERR_peek_error());
}

TEST_P(AeadRowTest, ReportsParametersLikeDefault) {
  CipherPtr ours = Fetch(GetParam().name, kRequireAwslc);
  CipherPtr theirs = Fetch(GetParam().name, kRequireDefault);
  ASSERT_TRUE(ours);
  ASSERT_TRUE(theirs);

  ExpectReportsLike(theirs.get(), ours.get());
}

// EVP_Cipher with a NULL input may be the only call that ends a message, so it
// has to check the tag (CVE-2026-75803 in OpenSSL's own ChaCha20-Poly1305). A
// pointer to no bytes leaves that to EVP_CipherFinal_ex.
TEST_F(AeadTest, ChecksTheTagHoweverTheMessageEnds) {
  const struct {
    const char *description;
    bool evp_cipher;
    bool has_in;
    bool has_out;
  } kEndings[] = {
      {"final alone", false, false, false},
      {"EVP_Cipher(NULL, NULL)", true, false, false},
      {"EVP_Cipher(out, NULL)", true, false, true},
      {"EVP_Cipher(NULL, in)", true, true, false},
      {"EVP_Cipher(out, in)", true, true, true},
  };
  const unsigned char kNothing[1] = {0};
  unsigned char unused[16];
  int len = 0;
  for (const char *name : {"AES-128-GCM", "AES-128-CCM", "ChaCha20-Poly1305"}) {
    CipherPtr ours = Fetch(name, kRequireAwslc);
    CipherPtr theirs = Fetch(name, kRequireDefault);
    ASSERT_TRUE(ours);
    ASSERT_TRUE(theirs);
    const bool ccm = EVP_CIPHER_get_mode(ours.get()) == EVP_CIPH_CCM_MODE;
    const Bytes key(EVP_CIPHER_get_key_length(ours.get()), 0x42);

    for (const Bytes &text : {Bytes(), plaintext_}) {
      // Everything ahead of the ending. |out| gets the text.
      const auto begin = [&](EVP_CIPHER *cipher, const Bytes &in,
                             const Bytes *tag, Bytes *out) -> CipherCtxPtr {
        CipherCtxPtr ctx = Start(cipher, tag == nullptr, key, iv_);
        out->assign(in.size() + 1, 0);
        if (!ctx || (tag != nullptr && !SetTag(ctx.get(), *tag)) ||
            (ccm && !DeclareLength(ctx.get(), in.size())) ||
            !AddAad(ctx.get(), aad_) ||
            (!in.empty() &&
             !EVP_CipherUpdate(ctx.get(), out->data(), &len, in.data(),
                               static_cast<int>(in.size())))) {
          return nullptr;
        }
        out->resize(in.size());
        return ctx;
      };
      Bytes ciphertext, out, tag, our_tag;
      CipherCtxPtr ctx = begin(theirs.get(), text, nullptr, &ciphertext);
      ASSERT_TRUE(ctx);
      if (text.empty()) {
        ASSERT_TRUE(EVP_CipherUpdate(ctx.get(), unused, &len, kNothing, 0));
      }
      ASSERT_TRUE(EVP_CipherFinal_ex(ctx.get(), unused, &len));
      ASSERT_TRUE(GetTag(ctx.get(), &tag, 12));
      Bytes forged = tag;
      forged[0] ^= 1;

      for (const auto &ending : kEndings) {
        // A CCM text is one piece, and has already ended the message.
        if (ccm && !text.empty() && ending.has_in) {
          continue;
        }
        SCOPED_TRACE(std::string(name) + ", " + std::to_string(text.size()) +
                     " bytes, " + ending.description);
        const auto end = [&](const CipherCtxPtr &open) {
          return (!ending.evp_cipher ||
                  EVP_Cipher(open.get(), ending.has_out ? unused : nullptr,
                             ending.has_in ? kNothing : nullptr, 0) == 0) &&
                 ((ending.evp_cipher && !ending.has_in) ||
                  EVP_CipherFinal_ex(open.get(), unused, &len));
        };
        ctx = begin(ours.get(), text, nullptr, &out);
        ASSERT_TRUE(ctx);
        EXPECT_TRUE(end(ctx));
        EXPECT_TRUE(GetTag(ctx.get(), &our_tag, 12));
        EXPECT_EQ(tag, our_tag);

        ctx = begin(ours.get(), ciphertext, &tag, &out);
        ASSERT_TRUE(ctx);
        EXPECT_TRUE(end(ctx));
        // A CCM text checks its own tag, before there is an ending to test.
        ctx = begin(ours.get(), ciphertext, &forged, &out);
        EXPECT_FALSE(ctx && end(ctx));
      }
    }
  }
  ERR_clear_error();
}

// Ending the message would leave the header unauthenticated.
TEST_F(AeadTest, RefusesToEndARecordWithoutItsText) {
  for (const char *name : {"AES-128-GCM", "AES-128-CCM", "ChaCha20-Poly1305"}) {
    SCOPED_TRACE(name);
    CipherPtr ours = Fetch(name, kRequireAwslc);
    ASSERT_TRUE(ours);
    const Bytes key(EVP_CIPHER_get_key_length(ours.get()), 0x42);
    unsigned char unused[16];
    int len = 0;
    for (bool evp_cipher : {false, true}) {
      unsigned char header[EVP_AEAD_TLS1_AAD_LEN] = {0, 0,  0, 0, 0, 0, 0,
                                                     0, 23, 3, 3, 0, 64};
      CipherCtxPtr ctx = Start(ours.get(), 1, key, iv_);
      ASSERT_TRUE(ctx);
      ASSERT_GT(EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_AEAD_TLS1_AAD,
                                    sizeof(header), header),
                0);
      EXPECT_FALSE(evp_cipher ? EVP_Cipher(ctx.get(), nullptr, nullptr, 0) >= 0
                              : EVP_CipherFinal_ex(ctx.get(), unused, &len));
    }
  }
  ERR_clear_error();
}

INSTANTIATE_TEST_SUITE_P(Aead, AeadRowTest, testing::ValuesIn(kAeadCases),
                         [](const testing::TestParamInfo<AeadCase> &info) {
                           return TestName(info.param.name);
                         });

// CCM asks for the whole message up front and settles it on the text, which is
// why the AEAD slots carry a second shape at all.
class CcmTest : public AeadTest {
 protected:
  void SetUp() override {
    AeadTest::SetUp();
    ours_ = Fetch("AES-128-CCM", kRequireAwslc);
    theirs_ = Fetch("AES-128-CCM", kRequireDefault);
    ASSERT_TRUE(ours_);
    ASSERT_TRUE(theirs_);
  }

  // One CCM message: the text's length, the additional data, the text, final.
  bool Seal(EVP_CIPHER *cipher, const Bytes &aad, const Bytes &text, Bytes *out,
            Bytes *tag, size_t taglen = 12) {
    CipherCtxPtr ctx = Start(cipher, 1, ccm_key_, ccm_iv_, taglen);
    return ctx && DeclareLength(ctx.get(), text.size()) &&
           (aad.empty() || AddAad(ctx.get(), aad)) &&
           Stream(ctx.get(), text, {}, out) && GetTag(ctx.get(), tag, taglen);
  }

  bool Open(EVP_CIPHER *cipher, const Bytes &aad, const Bytes &in,
            const Bytes &tag, Bytes *out) {
    CipherCtxPtr ctx = Start(cipher, 0, ccm_key_, ccm_iv_, tag.size());
    return ctx && SetTag(ctx.get(), tag) &&
           DeclareLength(ctx.get(), in.size()) &&
           (aad.empty() || AddAad(ctx.get(), aad)) &&
           Stream(ctx.get(), in, {}, out);
  }

  const Bytes ccm_key_ = Bytes(16, 0x2a);
  const Bytes ccm_iv_ = Bytes(12, 0x17);
};

TEST_F(CcmTest, InteroperatesWithDefault) {
  Bytes ciphertext, tag, out;
  ASSERT_TRUE(Seal(ours_.get(), aad_, plaintext_, &ciphertext, &tag));
  ASSERT_TRUE(Open(theirs_.get(), aad_, ciphertext, tag, &out));
  EXPECT_EQ(plaintext_, out);

  ASSERT_TRUE(Seal(theirs_.get(), aad_, plaintext_, &ciphertext, &tag));
  ASSERT_TRUE(Open(ours_.get(), aad_, ciphertext, tag, &out));
  EXPECT_EQ(plaintext_, out);
  EXPECT_EQ(0ul, ERR_peek_error());
}

// A caller with no additional data may skip the length declaration, which CCM
// still folds into the first block it authenticates.
TEST_F(CcmTest, UndeclaredLengthReachesAwslc) {
  Bytes ciphertext, tag, out;
  CipherCtxPtr ctx = Start(ours_.get(), 1, ccm_key_, ccm_iv_, 12);
  ASSERT_TRUE(ctx);
  ASSERT_TRUE(Stream(ctx.get(), plaintext_, {}, &ciphertext));
  ASSERT_TRUE(GetTag(ctx.get(), &tag, 12));

  EXPECT_TRUE(Open(theirs_.get(), Bytes(), ciphertext, tag, &out));
  EXPECT_EQ(plaintext_, out);
  EXPECT_EQ(0ul, ERR_peek_error());
}

// The tag length is part of a CCM message, so the peer rejects any other.
TEST_F(CcmTest, ShortenedTagReachesAwslc) {
  Bytes ciphertext, tag, out;
  ASSERT_TRUE(Seal(ours_.get(), aad_, plaintext_, &ciphertext, &tag, 4));
  ASSERT_EQ(4u, tag.size());
  EXPECT_TRUE(Open(theirs_.get(), aad_, ciphertext, tag, &out));
  EXPECT_EQ(plaintext_, out);

  CipherCtxPtr ctx = Start(ours_.get(), 0, ccm_key_, ccm_iv_, 8);
  ASSERT_TRUE(ctx);
  tag.resize(8, 0);
  ASSERT_TRUE(SetTag(ctx.get(), tag));
  ASSERT_TRUE(DeclareLength(ctx.get(), ciphertext.size()));
  EXPECT_FALSE(Stream(ctx.get(), ciphertext, {}, &out));
  EXPECT_EQ(1u, ProviderErrors(DrainErrors()).size());
}

// A message is made of its own nonce, length, and additional data, whatever the
// context was given before. The reference uses a new context for each.
TEST_F(CcmTest, StartsEveryMessageFresh) {
  using Step = std::function<bool(EVP_CIPHER_CTX *)>;
  const Step length = [&](EVP_CIPHER_CTX *ctx) {
    return DeclareLength(ctx, plaintext_.size());
  };
  const Step other_length = [&](EVP_CIPHER_CTX *ctx) {
    return DeclareLength(ctx, plaintext_.size() + 1);
  };
  const Step aad = [&](EVP_CIPHER_CTX *ctx) { return AddAad(ctx, aad_); };
  const Step empty_aad = [&](EVP_CIPHER_CTX *ctx) {
    int len = 0;
    return EVP_CipherUpdate(ctx, nullptr, &len, aad_.data(), 0);
  };
  const Step restart = [&](EVP_CIPHER_CTX *ctx) {
    return EVP_EncryptInit_ex2(ctx, nullptr, nullptr, ccm_iv_.data(), nullptr);
  };
  struct {
    const char *name;
    std::vector<Step> steps;
    Bytes authenticated;
  } const kCases[] = {
      {"abandoned after its additional data", {length, aad, restart}, {}},
      {"empty additional data after some",
       {restart, length, aad, empty_aad},
       aad_},
      {"empty additional data before the length", {restart, empty_aad}, {}},
      {"length declared again", {restart, other_length, aad, length}, {}},
  };
  for (const auto &c : kCases) {
    SCOPED_TRACE(c.name);
    Bytes want, want_tag, out, tag;
    ASSERT_TRUE(
        Seal(theirs_.get(), c.authenticated, plaintext_, &want, &want_tag));
    CipherCtxPtr ctx =
        Start(ours_.get(), 1, ccm_key_, Bytes(ccm_iv_.size(), 0x55), 12);
    ASSERT_TRUE(ctx);
    for (const Step &step : c.steps) {
      ASSERT_TRUE(step(ctx.get()));
    }
    ASSERT_TRUE(Stream(ctx.get(), plaintext_, {}, &out));
    ASSERT_TRUE(GetTag(ctx.get(), &tag, 12));
    EXPECT_EQ(want, out);
    EXPECT_EQ(want_tag, tag);
  }

  // Additional data needs the length of its own message first.
  CipherCtxPtr ctx = Start(ours_.get(), 1, ccm_key_, ccm_iv_, 12);
  ASSERT_TRUE(ctx);
  ASSERT_TRUE(length(ctx.get()));
  ASSERT_TRUE(restart(ctx.get()));
  EXPECT_FALSE(aad(ctx.get()));
  ERR_clear_error();
}

// The tag covers the declared length, so a text of any other is refused.
TEST_F(CcmTest, TextMatchesItsDeclaredLength) {
  Bytes out(plaintext_.size());
  int len = 0;
  for (bool text : {true, false}) {
    SCOPED_TRACE(text ? "a shorter text" : "no text");
    CipherCtxPtr ctx = Start(ours_.get(), 1, ccm_key_, ccm_iv_, 12);
    ASSERT_TRUE(ctx);
    ASSERT_TRUE(DeclareLength(ctx.get(), plaintext_.size()));
    ERR_clear_error();
    EXPECT_FALSE(
        text ? EVP_EncryptUpdate(ctx.get(), out.data(), &len, plaintext_.data(),
                                 static_cast<int>(plaintext_.size() - 1))
             : EVP_EncryptFinal_ex(ctx.get(), out.data(), &len));
    EXPECT_EQ(1u, ProviderErrors(DrainErrors()).size());
  }
}

// A caller that checks only final must not take a forgery for authentic.
TEST_F(CcmTest, FinalFailsAfterForgery) {
  Bytes ciphertext, tag, out(plaintext_.size());
  ASSERT_TRUE(Seal(theirs_.get(), aad_, plaintext_, &ciphertext, &tag));
  tag[0] ^= 1;
  CipherCtxPtr ctx = Start(ours_.get(), 0, ccm_key_, ccm_iv_, 12);
  ASSERT_TRUE(ctx);
  ASSERT_TRUE(SetTag(ctx.get(), tag));
  ASSERT_TRUE(DeclareLength(ctx.get(), ciphertext.size()));
  ASSERT_TRUE(AddAad(ctx.get(), aad_));
  int len = 0;
  ERR_clear_error();
  EXPECT_FALSE(EVP_DecryptUpdate(ctx.get(), out.data(), &len, ciphertext.data(),
                                 static_cast<int>(ciphertext.size())));
  EXPECT_EQ(Bytes(out.size(), 0), out);
  // Unlike the other AEADs, and as in OpenSSL.
  EXPECT_EQ(1u, ProviderErrors(DrainErrors()).size());
  EXPECT_FALSE(EVP_DecryptFinal_ex(ctx.get(), out.data(), &len));
  ERR_clear_error();
}

// Nor may final repeat the last message's success for what came after it. The
// same tag again and an update with no bytes bring nothing new to answer for.
TEST_F(CcmTest, FinalAnswersOnlyForTheLastMessage) {
  Bytes ciphertext, tag, out(plaintext_.size());
  ASSERT_TRUE(Seal(theirs_.get(), {}, plaintext_, &ciphertext, &tag));
  int len = 0;
  const auto update = [&](EVP_CIPHER_CTX *ctx, const unsigned char *in,
                          size_t in_len) {
    return EVP_DecryptUpdate(ctx, out.data(), &len, in,
                             static_cast<int>(in_len));
  };
  struct {
    const char *name;
    std::function<void(EVP_CIPHER_CTX *)> then;
    bool still_good;
  } const kCases[] = {
      {"the same tag", [&](EVP_CIPHER_CTX *ctx) { SetTag(ctx, tag); }, true},
      {"another tag",
       [&](EVP_CIPHER_CTX *ctx) { SetTag(ctx, Bytes(12, 0x99)); }, false},
      {"no bytes",
       [&](EVP_CIPHER_CTX *ctx) { update(ctx, ciphertext.data(), 0); }, true},
      {"another text",
       [&](EVP_CIPHER_CTX *ctx) {
         update(ctx, ciphertext.data(), ciphertext.size());
       },
       false},
      {"a text that is missing",
       [&](EVP_CIPHER_CTX *ctx) { update(ctx, nullptr, ciphertext.size()); },
       false},
  };
  for (const auto &c : kCases) {
    SCOPED_TRACE(c.name);
    CipherCtxPtr ctx = Start(ours_.get(), 0, ccm_key_, ccm_iv_, 12);
    ASSERT_TRUE(ctx);
    ASSERT_TRUE(SetTag(ctx.get(), tag));
    ASSERT_TRUE(update(ctx.get(), ciphertext.data(), ciphertext.size()));
    c.then(ctx.get());
    EXPECT_EQ(c.still_good, EVP_DecryptFinal_ex(ctx.get(), out.data(), &len));
  }
  ERR_clear_error();
}

// The text is where the application is asked, so its veto has to outlast it.
TEST_F(CcmTest, VetoFailsFinal) {
  if (!kFipsBuild) {
    GTEST_SKIP() << "only a FIPS build consults the indicator callback";
  }
  Bytes out(plaintext_.size());
  CipherCtxPtr ctx = Start(ours_.get(), 1, ccm_key_, ccm_iv_, 12);
  ASSERT_TRUE(ctx);
  int len = 0;
  {
    UnapprovedCallCounter vetoed(libctx(), 0);
    EXPECT_FALSE(EVP_EncryptUpdate(ctx.get(), out.data(), &len,
                                   plaintext_.data(),
                                   static_cast<int>(plaintext_.size())));
  }
  EXPECT_FALSE(EVP_EncryptFinal_ex(ctx.get(), out.data(), &len));
  ERR_clear_error();
}

// EVP_Cipher reaches its own slot. Only an update can declare the length.
TEST_F(CcmTest, RunsThroughEvpCipherLikeDefault) {
  const unsigned int aad_len = static_cast<unsigned int>(aad_.size());
  const unsigned int text_len = static_cast<unsigned int>(plaintext_.size());
  std::vector<int> returned[2];
  Bytes out[2], tag[2];
  EVP_CIPHER *const ciphers[] = {ours_.get(), theirs_.get()};
  for (size_t i = 0; i < 2; i++) {
    CipherCtxPtr ctx = Start(ciphers[i], 1, ccm_key_, ccm_iv_, 12);
    ASSERT_TRUE(ctx);
    ASSERT_TRUE(DeclareLength(ctx.get(), text_len));
    out[i].resize(plaintext_.size());
    returned[i] = {
        EVP_Cipher(ctx.get(), nullptr, aad_.data(), aad_len),
        EVP_Cipher(ctx.get(), out[i].data(), plaintext_.data(), text_len)};
    ASSERT_TRUE(GetTag(ctx.get(), &tag[i], 12));
  }
  EXPECT_EQ(returned[1], returned[0]);
  EXPECT_EQ(out[1], out[0]);
  EXPECT_EQ(tag[1], tag[0]);
}

// The default tag length, and the one a message settled on, as default reports
// them. AWS-LC's own defaults are 14 bytes and a 13-byte nonce.
TEST_F(CcmTest, ReportsLengthsLikeDefault) {
  for (const char *name : {"AES-128-CCM", "AES-192-CCM", "AES-256-CCM"}) {
    SCOPED_TRACE(name);
    CipherPtr ours = Fetch(name, kRequireAwslc);
    CipherPtr theirs = Fetch(name, kRequireDefault);
    ASSERT_TRUE(ours);
    ASSERT_TRUE(theirs);
    ExpectReportsLike(theirs.get(), ours.get());

    CipherCtxPtr mine(EVP_CIPHER_CTX_new());
    CipherCtxPtr other(EVP_CIPHER_CTX_new());
    ASSERT_TRUE(mine);
    ASSERT_TRUE(other);
    ASSERT_TRUE(
        EVP_EncryptInit_ex2(mine.get(), ours.get(), nullptr, nullptr, nullptr));
    ASSERT_TRUE(EVP_EncryptInit_ex2(other.get(), theirs.get(), nullptr, nullptr,
                                    nullptr));
    EXPECT_EQ(EVP_CIPHER_CTX_get_tag_length(other.get()),
              EVP_CIPHER_CTX_get_tag_length(mine.get()));
    EXPECT_EQ(EVP_CIPHER_CTX_get_iv_length(other.get()),
              EVP_CIPHER_CTX_get_iv_length(mine.get()));
  }
}

TEST_F(CcmTest, DeclaresParams) {
  for (const char *name : {"AES-128-CCM", "ChaCha20-Poly1305"}) {
    SCOPED_TRACE(name);
    CipherPtr cipher = Fetch(name, kRequireAwslc);
    ASSERT_TRUE(cipher);
    EXPECT_EQ((std::set<std::string>{
                  OSSL_CIPHER_PARAM_KEYLEN, OSSL_CIPHER_PARAM_IVLEN,
                  OSSL_CIPHER_PARAM_AEAD_TAGLEN, OSSL_CIPHER_PARAM_IV,
                  OSSL_CIPHER_PARAM_UPDATED_IV, OSSL_CIPHER_PARAM_AEAD_TAG,
                  OSSL_CIPHER_PARAM_AEAD_TLS1_AAD_PAD,
                  OSSL_CIPHER_PARAM_FIPS_APPROVED_INDICATOR}),
              Names(EVP_CIPHER_gettable_ctx_params(cipher.get())));
    EXPECT_EQ((std::set<std::string>{OSSL_CIPHER_PARAM_AEAD_IVLEN,
                                     OSSL_CIPHER_PARAM_AEAD_TAG,
                                     OSSL_CIPHER_PARAM_AEAD_TLS1_AAD,
                                     OSSL_CIPHER_PARAM_AEAD_TLS1_IV_FIXED}),
              Names(EVP_CIPHER_settable_ctx_params(cipher.get())));
  }
}

// A text settles its message, so nothing may follow it under the same IV, and
// final must not run it a second time.
TEST_F(CcmTest, TextEndsTheMessage) {
  Bytes ciphertext, tag, out;
  CipherCtxPtr ctx = Start(ours_.get(), 1, ccm_key_, ccm_iv_, 12);
  ASSERT_TRUE(ctx);
  ASSERT_TRUE(DeclareLength(ctx.get(), plaintext_.size()));
  ASSERT_TRUE(Stream(ctx.get(), plaintext_, {}, &ciphertext));
  ASSERT_TRUE(GetTag(ctx.get(), &tag, 12));

  int len = 0;
  ERR_clear_error();
  out.assign(plaintext_.size(), 0);
  EXPECT_FALSE(EVP_EncryptUpdate(ctx.get(), out.data(), &len, plaintext_.data(),
                                 static_cast<int>(plaintext_.size())));
  EXPECT_EQ(1u, ProviderErrors(DrainErrors()).size());

  // A new IV starts the next message, and its ciphertext matches the first.
  ASSERT_TRUE(EVP_EncryptInit_ex2(ctx.get(), nullptr, nullptr, ccm_iv_.data(),
                                  nullptr));
  ASSERT_TRUE(DeclareLength(ctx.get(), plaintext_.size()));
  ASSERT_TRUE(Stream(ctx.get(), plaintext_, {}, &out));
  EXPECT_EQ(ciphertext, out);
}

// A message with no text has a tag too, and final is what checks or makes it.
TEST_F(CcmTest, FinalCompletesAMessageWithNoText) {
  Bytes empty, tag, out;
  ASSERT_TRUE(Seal(ours_.get(), aad_, empty, &out, &tag));
  EXPECT_TRUE(Open(theirs_.get(), aad_, empty, tag, &out));

  CipherCtxPtr ctx = Start(ours_.get(), 0, ccm_key_, ccm_iv_, 12);
  ASSERT_TRUE(ctx);
  ASSERT_TRUE(SetTag(ctx.get(), tag));
  ASSERT_TRUE(DeclareLength(ctx.get(), 0));
  ASSERT_TRUE(AddAad(ctx.get(), aad_));
  int len = 0;
  EXPECT_TRUE(EVP_DecryptFinal_ex(ctx.get(), nullptr, &len));

  Bytes wrong = tag;
  wrong[0] ^= 1;
  ctx = Start(ours_.get(), 0, ccm_key_, ccm_iv_, 12);
  ASSERT_TRUE(ctx);
  ASSERT_TRUE(SetTag(ctx.get(), wrong));
  ASSERT_TRUE(DeclareLength(ctx.get(), 0));
  ASSERT_TRUE(AddAad(ctx.get(), aad_));
  ERR_clear_error();
  EXPECT_FALSE(EVP_DecryptFinal_ex(ctx.get(), nullptr, &len));
  EXPECT_EQ(1u, ProviderErrors(DrainErrors()).size());
}

TEST_F(CcmTest, ReportsFipsIndicatorByEntryPoint) {
  struct {
    const char *name;
    const char *cipher;
    size_t taglen;
    size_t ivlen;
    int approved;
  } const kCases[] = {
      {"the Bluetooth parameters", "AES-128-CCM", 4, 13, 1},
      {"a longer tag", "AES-128-CCM", 12, 13, 0},
      {"a shorter nonce", "AES-128-CCM", 4, 12, 0},
      {"a 256-bit key", "AES-256-CCM", 4, 13, 0},
  };
  for (const auto &c : kCases) {
    SCOPED_TRACE(c.name);
    CipherPtr cipher = Fetch(c.cipher, kRequireAwslc);
    ASSERT_TRUE(cipher);
    const Bytes key(EVP_CIPHER_get_key_length(cipher.get()), 0x2a);
    const Bytes iv(c.ivlen, 0x17);
    Bytes out, tag;
    CipherCtxPtr ctx = Start(cipher.get(), 1, key, iv, c.taglen);
    ASSERT_TRUE(ctx);
    ASSERT_TRUE(DeclareLength(ctx.get(), plaintext_.size()));
    UnapprovedCallCounter counter(libctx());
    ASSERT_TRUE(Stream(ctx.get(), plaintext_, {}, &out));
    EXPECT_EQ(kFipsBuild && c.approved, FipsIndicator(ctx.get()));
    // The text finished the message, so final must not ask a second time.
    EXPECT_EQ(kFipsBuild && !c.approved, counter.count());
    // An init that starts no message leaves the last one's verdict alone.
    ASSERT_TRUE(
        EVP_EncryptInit_ex2(ctx.get(), nullptr, nullptr, nullptr, nullptr));
    EXPECT_EQ(kFipsBuild && c.approved, FipsIndicator(ctx.get()));
  }
}

TEST_F(AeadTest, DeclaresParams) {
  EXPECT_EQ((std::set<std::string>{
                OSSL_CIPHER_PARAM_KEYLEN, OSSL_CIPHER_PARAM_IVLEN,
                OSSL_CIPHER_PARAM_AEAD_TAGLEN, OSSL_CIPHER_PARAM_IV,
                OSSL_CIPHER_PARAM_UPDATED_IV, OSSL_CIPHER_PARAM_AEAD_TAG,
                OSSL_CIPHER_PARAM_AEAD_TLS1_AAD_PAD,
                OSSL_CIPHER_PARAM_AEAD_TLS1_GET_IV_GEN,
                OSSL_CIPHER_PARAM_AEAD_IV_GENERATED,
                OSSL_CIPHER_PARAM_FIPS_APPROVED_INDICATOR}),
            Names(EVP_CIPHER_gettable_ctx_params(ours_.get())));
  EXPECT_EQ(
      (std::set<std::string>{
          OSSL_CIPHER_PARAM_AEAD_IVLEN, OSSL_CIPHER_PARAM_AEAD_TAG,
          OSSL_CIPHER_PARAM_AEAD_TLS1_AAD, OSSL_CIPHER_PARAM_AEAD_TLS1_IV_FIXED,
          OSSL_CIPHER_PARAM_AEAD_TLS1_SET_IV_INV}),
      Names(EVP_CIPHER_settable_ctx_params(ours_.get())));
}

// The IV length and the shortened tag reach AWS-LC, or the peer rejects them.
TEST_F(AeadTest, InteroperatesWithDefault) {
  const Bytes iv(20, 0x17);
  struct {
    EVP_CIPHER *seal;
    EVP_CIPHER *open;
  } const kLegs[] = {{ours_.get(), theirs_.get()},
                     {theirs_.get(), ours_.get()}};
  for (const auto &leg : kLegs) {
    SCOPED_TRACE(leg.seal == ours_.get() ? "awslc seals" : "default seals");
    Bytes ciphertext, tag, out;
    CipherCtxPtr seal = Start(leg.seal, 1, key_, iv);
    ASSERT_TRUE(seal);
    ASSERT_TRUE(AddAad(seal.get(), aad_));
    ASSERT_TRUE(Stream(seal.get(), plaintext_, {}, &ciphertext));
    ASSERT_TRUE(GetTag(seal.get(), &tag, 12));

    CipherCtxPtr open = Start(leg.open, 0, key_, iv);
    ASSERT_TRUE(open);
    ASSERT_TRUE(SetTag(open.get(), tag));
    EXPECT_EQ(12, EVP_CIPHER_CTX_get_tag_length(open.get()));
    ASSERT_TRUE(AddAad(open.get(), aad_));
    ASSERT_TRUE(Stream(open.get(), ciphertext, {}, &out));
    EXPECT_EQ(plaintext_, out);
  }
  EXPECT_EQ(0ul, ERR_peek_error());
}

// OpenSSL's documented behavior for GCM given a key and no IV.
TEST_F(AeadTest, GeneratesIvWhenGivenNone) {
  Bytes ivs[2];
  for (Bytes &iv : ivs) {
    Bytes ciphertext, tag, out;
    CipherCtxPtr seal = Start(ours_.get(), 1, key_, {});
    ASSERT_TRUE(seal);
    ASSERT_TRUE(Stream(seal.get(), plaintext_, {}, &ciphertext));
    ASSERT_TRUE(GetTag(seal.get(), &tag));
    ASSERT_TRUE(GetIv(seal.get(), &iv));
    EXPECT_EQ(1, IvGenerated(seal.get()));

    CipherCtxPtr open = Start(theirs_.get(), 0, key_, iv);
    ASSERT_TRUE(open);
    ASSERT_TRUE(SetTag(open.get(), tag));
    ASSERT_TRUE(Stream(open.get(), ciphertext, {}, &out));
    EXPECT_EQ(plaintext_, out);
  }
  EXPECT_NE(ivs[0], ivs[1]);

  // One byte short of what may be random.
  CipherCtxPtr seal = Start(ours_.get(), 1, key_, {});
  ASSERT_TRUE(seal);
  ASSERT_GT(
      EVP_CIPHER_CTX_ctrl(seal.get(), EVP_CTRL_AEAD_SET_IVLEN, 11, nullptr), 0);
  Bytes ciphertext;
  EXPECT_FALSE(Stream(seal.get(), plaintext_, {}, &ciphertext));
  EXPECT_FALSE(ProviderErrors(DrainErrors()).empty());
}

// Once a message has begun under an IV, nothing but a new IV starts another.
TEST_F(AeadTest, RefusesToReuseAnIv) {
  const auto rekey = [this](EVP_CIPHER_CTX *ctx) {
    return EVP_EncryptInit_ex2(ctx, nullptr, key_.data(), nullptr, nullptr);
  };
  struct {
    const char *name;
    bool finish;
    std::function<int(EVP_CIPHER_CTX *)> then;
  } const kCases[] = {
      {"finished", true, [](EVP_CIPHER_CTX *) { return 1; }},
      {"finished, then given a key", true, rekey},
      {"abandoned for a key", false, rekey},
      {"abandoned for an IV length", false,
       [](EVP_CIPHER_CTX *ctx) {
         return EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, 16, nullptr);
       }},
  };
  for (const auto &c : kCases) {
    SCOPED_TRACE(c.name);
    unsigned char out[64];
    int len = 0;
    CipherCtxPtr ctx = Start(ours_.get(), 1, key_, iv_);
    ASSERT_TRUE(ctx);
    ASSERT_TRUE(EVP_EncryptUpdate(ctx.get(), out, &len, plaintext_.data(), 16));
    if (c.finish) {
      ASSERT_TRUE(EVP_EncryptFinal_ex(ctx.get(), out, &len));
    }
    ASSERT_GT(c.then(ctx.get()), 0);

    ERR_clear_error();
    Bytes in_place = plaintext_;
    EXPECT_FALSE(EVP_EncryptUpdate(ctx.get(), in_place.data(), &len,
                                   in_place.data(), 16));
    EXPECT_EQ(plaintext_, in_place);
    const std::vector<ErrorRecord> ours = ProviderErrors(DrainErrors());
    ASSERT_EQ(1u, ours.size());
    EXPECT_EQ(CipherReason(kAwslcCipherInputNotInitialized), ours[0].reason());

    const Bytes fresh(EVP_CIPHER_CTX_get_iv_length(ctx.get()), 0x5c);
    ASSERT_TRUE(EVP_EncryptInit_ex2(ctx.get(), nullptr, nullptr, fresh.data(),
                                    nullptr));
    EXPECT_TRUE(EVP_EncryptUpdate(ctx.get(), out, &len, plaintext_.data(), 16));
  }
}

// AWS-LC refuses everything after a failed update until an init, which need not
// bring a key or an IV when it counts the IVs itself.
TEST_F(AeadTest, RecoversFromFailedUpdate) {
  CipherCtxPtr ctx = Start(ours_.get(), 1, key_, {});
  ASSERT_TRUE(ctx);
  Bytes iv = iv_, out;
  ASSERT_GT(
      EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_IV_FIXED, -1, iv.data()),
      0);
  int len = 0;
  out.resize(plaintext_.size());
  ASSERT_TRUE(EVP_EncryptUpdate(ctx.get(), out.data(), &len, plaintext_.data(),
                                static_cast<int>(plaintext_.size())));
  ASSERT_FALSE(AddAad(ctx.get(), aad_)) << "additional data after the text";
  ASSERT_TRUE(
      EVP_EncryptInit_ex2(ctx.get(), nullptr, nullptr, nullptr, nullptr));
  ASSERT_GT(EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_IV_GEN, -1, iv.data()),
            0);
  ERR_clear_error();
  EXPECT_TRUE(Stream(ctx.get(), plaintext_, {}, &out));
}

// AWS-LC alone would run the second key under the first IV, which it saved
// because no key had arrived yet.
TEST_F(AeadTest, RekeysUnderTheLatestIv) {
  const Bytes other_key(32, 0x3b);
  const Bytes stale(12, 0x01);
  Bytes ciphertext, tag, out;
  CipherCtxPtr seal = Start(ours_.get(), 1, {}, stale);
  ASSERT_TRUE(seal);
  ASSERT_TRUE(EVP_EncryptInit_ex2(seal.get(), nullptr, other_key.data(),
                                  iv_.data(), nullptr));
  ASSERT_TRUE(
      EVP_EncryptInit_ex2(seal.get(), nullptr, key_.data(), nullptr, nullptr));
  ASSERT_TRUE(Stream(seal.get(), plaintext_, {}, &ciphertext));
  ASSERT_TRUE(GetTag(seal.get(), &tag));

  CipherCtxPtr open = Start(theirs_.get(), 0, key_, iv_);
  ASSERT_TRUE(open);
  ASSERT_TRUE(SetTag(open.get(), tag));
  ASSERT_TRUE(Stream(open.get(), ciphertext, {}, &out));
  EXPECT_EQ(plaintext_, out);
}

// The plaintext is already out, so this result is all that tells a caller to
// drop it. A caller may read anything on the queue as some other failure.
TEST_F(AeadTest, BadTagFailsWithNothingQueued) {
  for (const char *name : {"AES-256-GCM", "ChaCha20-Poly1305"}) {
    CipherPtr cipher = Fetch(name, kRequireAwslc);
    ASSERT_TRUE(cipher);
    Bytes ciphertext, tag, out;
    CipherCtxPtr seal = Start(cipher.get(), 1, key_, iv_);
    ASSERT_TRUE(seal);
    ASSERT_TRUE(Stream(seal.get(), plaintext_, {}, &ciphertext));
    ASSERT_TRUE(GetTag(seal.get(), &tag));
    tag[0] ^= 1;

    for (bool evp_cipher : {false, true}) {
      SCOPED_TRACE(std::string(name) + (evp_cipher ? ", EVP_Cipher" : ""));
      CipherCtxPtr open = Start(cipher.get(), 0, key_, iv_);
      ASSERT_TRUE(open);
      ASSERT_TRUE(SetTag(open.get(), tag));
      out.assign(ciphertext.size(), 0);
      int len = 0;
      ASSERT_TRUE(EVP_DecryptUpdate(open.get(), out.data(), &len,
                                    ciphertext.data(),
                                    static_cast<int>(ciphertext.size())));
      EXPECT_EQ(plaintext_, out);
      ERR_clear_error();
      const auto end = [&] {
        return evp_cipher ? EVP_Cipher(open.get(), nullptr, nullptr, 0) >= 0
                          : EVP_DecryptFinal_ex(open.get(), out.data(), &len);
      };
      EXPECT_FALSE(end());
      EXPECT_TRUE(DrainErrors().empty());

      // The message is over, and ending it again is some other failure.
      EXPECT_FALSE(end());
      const std::vector<ErrorRecord> ours = ProviderErrors(DrainErrors());
      ASSERT_EQ(1u, ours.size());
      EXPECT_EQ(CipherReason(kAwslcCipherInputNotInitialized),
                ours[0].reason());
    }
  }
}

// OpenSSH's use of GCM: a whole first IV, one more IV per packet, and
// EVP_Cipher for the additional data, the payload, and the end.
TEST_F(AeadTest, CountsIvsUpLikeDefault) {
  // Its counter carries out of the last byte on the first increment.
  Bytes first = iv_;
  first.back() = 0xff;
  std::vector<Bytes> results[2];
  EVP_CIPHER *const ciphers[] = {ours_.get(), theirs_.get()};
  for (size_t i = 0; i < 2; i++) {
    CipherCtxPtr ctx = Start(ciphers[i], 1, key_, {});
    ASSERT_TRUE(ctx);
    ASSERT_GT(EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_IV_FIXED, -1,
                                  first.data()),
              0);
    // Each IV read here is one an application may save and resume from.
    Bytes pending, updated;
    ASSERT_TRUE(GetIv(ctx.get(), &pending));
    results[i].push_back(pending);
    for (int want : {1, -1}) {
      Bytes iv(12, 0), out(plaintext_.size()), tag;
      ASSERT_GT(
          EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_IV_GEN, want, iv.data()),
          0);
      ASSERT_GE(EVP_Cipher(ctx.get(), nullptr, aad_.data(),
                           static_cast<unsigned int>(aad_.size())),
                0);
      ASSERT_GE(EVP_Cipher(ctx.get(), out.data(), plaintext_.data(),
                           static_cast<unsigned int>(plaintext_.size())),
                0);
      ASSERT_GE(EVP_Cipher(ctx.get(), nullptr, nullptr, 0), 0);
      ASSERT_TRUE(GetTag(ctx.get(), &tag));
      ASSERT_TRUE(GetUpdatedIv(ctx.get(), &updated));
      results[i].insert(results[i].end(), {iv, out, tag, updated});
    }
  }
  EXPECT_EQ(results[1], results[0]);
  EXPECT_EQ(0ul, ERR_peek_error());
}

// The peer's part of the IV reaches AWS-LC, along with the bytes that neither
// part covers, or the tag would not match.
TEST_F(AeadTest, DecryptsUnderInvocationFieldFromPeer) {
  Bytes ciphertext, tag, out;
  CipherCtxPtr seal = Start(theirs_.get(), 1, key_, iv_);
  ASSERT_TRUE(seal);
  ASSERT_TRUE(Stream(seal.get(), plaintext_, {}, &ciphertext));
  ASSERT_TRUE(GetTag(seal.get(), &tag));

  Bytes previous = iv_;
  previous.front() ^= 1;
  previous.back() ^= 1;
  Bytes fixed(iv_.begin(), iv_.begin() + 4);
  Bytes invocation(iv_.end() - 4, iv_.end());
  CipherCtxPtr open = Start(ours_.get(), 0, key_, previous);
  ASSERT_TRUE(open);
  ASSERT_GT(EVP_CIPHER_CTX_ctrl(open.get(), EVP_CTRL_GCM_SET_IV_FIXED, 4,
                                fixed.data()),
            0);
  ASSERT_GT(EVP_CIPHER_CTX_ctrl(open.get(), EVP_CTRL_GCM_SET_IV_INV, 4,
                                invocation.data()),
            0);
  ASSERT_TRUE(SetTag(open.get(), tag));
  ASSERT_TRUE(Stream(open.get(), ciphertext, {}, &out));
  EXPECT_EQ(plaintext_, out);
}

// The TLS 1.2 record interface as libssl drives it.
class TlsRecords {
 public:
  // |taglen| and |ivlen| of 0 leave the cipher's own, as TLS 1.2 GCM does. An
  // |iv| is the whole fixed IV of a cipher whose records carry none.
  TlsRecords(EVP_CIPHER *cipher, int encrypt, const Bytes &key,
             size_t taglen = 0, size_t ivlen = 0, const Bytes &iv = {})
      : encrypt_(encrypt),
        tag_len_(taglen == 0 ? 16 : taglen),
        explicit_len_(iv.empty() ? 8 : 0),
        ctx_(EVP_CIPHER_CTX_new()) {
    unsigned int version = 0x0303;
    size_t mac_size = 0;
    Bytes fixed = iv.empty() ? Bytes({1, 2, 3, 4}) : iv;
    // libssl gives a whole IV with the key. The parameter takes one too, so
    // opening uses that.
    const bool iv_with_key = encrypt && !iv.empty();
    // libssl sends these to every record cipher.
    const OSSL_PARAM params[] = {
        OSSL_PARAM_construct_uint(OSSL_CIPHER_PARAM_TLS_VERSION, &version),
        OSSL_PARAM_construct_size_t(OSSL_CIPHER_PARAM_TLS_MAC_SIZE, &mac_size),
        OSSL_PARAM_construct_end()};
    ready_ = ctx_ &&
             EVP_CipherInit_ex2(ctx_.get(), cipher, nullptr, nullptr, encrypt,
                                nullptr) &&
             (ivlen == 0 ||
              EVP_CIPHER_CTX_ctrl(ctx_.get(), EVP_CTRL_AEAD_SET_IVLEN,
                                  static_cast<int>(ivlen), nullptr) > 0) &&
             (taglen == 0 ||
              EVP_CIPHER_CTX_ctrl(ctx_.get(), EVP_CTRL_AEAD_SET_TAG,
                                  static_cast<int>(taglen), nullptr) > 0) &&
             EVP_CipherInit_ex2(ctx_.get(), nullptr, key.data(),
                                iv_with_key ? iv.data() : nullptr, encrypt,
                                nullptr) &&
             (iv_with_key ||
              EVP_CIPHER_CTX_ctrl(ctx_.get(), EVP_CTRL_AEAD_SET_IV_FIXED,
                                  static_cast<int>(fixed.size()),
                                  fixed.data()) > 0) &&
             EVP_CIPHER_CTX_set_params(ctx_.get(), params);
  }

  // Runs one record in place. Sealing takes and opening returns the payload; a
  // failure returns what is left of the record.
  bool Run(const Bytes &in, Bytes *out) {
    Bytes record = in;
    if (encrypt_) {
      record.insert(record.begin(), explicit_len_, 0);
    }
    unsigned char aad[EVP_AEAD_TLS1_AAD_LEN] = {0, 0,           0,  0, 0, 0,
                                                0, sequence_++, 23, 3, 3};
    aad[11] = static_cast<unsigned char>(record.size() >> 8);
    aad[12] = static_cast<unsigned char>(record.size());
    const int pad = EVP_CIPHER_CTX_ctrl(ctx_.get(), EVP_CTRL_AEAD_TLS1_AAD,
                                        sizeof(aad), aad);
    if (!ready_ || pad != static_cast<int>(tag_len_)) {
      return false;
    }
    if (encrypt_) {
      record.resize(record.size() + pad);
    }
    int len = 0;
    if (!EVP_CipherUpdate(ctx_.get(), record.data(), &len, record.data(),
                          static_cast<int>(record.size()))) {
      *out = record;
      return false;
    }
    const auto payload = record.begin() + explicit_len_;
    *out = encrypt_ ? record : Bytes(payload, payload + len);
    return true;
  }

  EVP_CIPHER_CTX *ctx() { return ctx_.get(); }

 private:
  int encrypt_;
  size_t tag_len_;
  size_t explicit_len_;
  CipherCtxPtr ctx_;
  bool ready_ = false;
  unsigned char sequence_ = 0;
};

TEST_F(AeadTest, Tls12RecordsInteroperateWithDefault) {
  struct {
    EVP_CIPHER *seal;
    EVP_CIPHER *open;
  } const kLegs[] = {{ours_.get(), theirs_.get()},
                     {theirs_.get(), ours_.get()}};
  for (const auto &leg : kLegs) {
    SCOPED_TRACE(leg.seal == ours_.get() ? "awslc seals" : "default seals");
    TlsRecords seal(leg.seal, 1, key_);
    TlsRecords open(leg.open, 0, key_);
    Bytes previous;
    for (const Bytes &payload : {plaintext_, Bytes(), aad_}) {
      Bytes record, out;
      ASSERT_TRUE(seal.Run(payload, &record));
      ASSERT_EQ(8 + payload.size() + 16, record.size());
      const Bytes explicit_iv(record.begin(), record.begin() + 8);
      EXPECT_NE(previous, explicit_iv);
      previous = explicit_iv;
      ASSERT_TRUE(open.Run(record, &out));
      EXPECT_EQ(payload, out);
    }
  }
  EXPECT_EQ(0ul, ERR_peek_error());
}

// What is left of a record after its IV and tag cannot be negative.
TEST_F(AeadTest, RefusesTls12RecordShorterThanItsOverhead) {
  TlsRecords open(ours_.get(), 0, key_);
  for (unsigned char size : {8 + 16, 8 + 16 - 1}) {
    SCOPED_TRACE(size);
    unsigned char aad[EVP_AEAD_TLS1_AAD_LEN] = {0, 0,  0, 0, 0, 0,   0,
                                                0, 23, 3, 3, 0, size};
    EXPECT_EQ(size == 8 + 16 ? 16 : 0,
              EVP_CIPHER_CTX_ctrl(open.ctx(), EVP_CTRL_AEAD_TLS1_AAD,
                                  sizeof(aad), aad));
  }
  EXPECT_FALSE(ProviderErrors(DrainErrors()).empty());
}

// DTLS drops a record that fails and goes on with the same context.
TEST_F(AeadTest, Tls12RecordsContinuePastForgery) {
  TlsRecords seal(theirs_.get(), 1, key_);
  TlsRecords open(ours_.get(), 0, key_);
  Bytes record, out;
  ASSERT_TRUE(seal.Run(plaintext_, &record));
  record.back() ^= 1;
  EXPECT_FALSE(open.Run(record, &out));
  EXPECT_EQ(Bytes(record.size(), 0), out);
  EXPECT_TRUE(DrainErrors().empty());

  ASSERT_TRUE(seal.Run(plaintext_, &record));
  ASSERT_TRUE(open.Run(record, &out));
  EXPECT_EQ(plaintext_, out);
}

// A CCM record carries its sequence number where a GCM record carries a
// counter, and AWS-LC has no control for either.
TEST_F(CcmTest, Tls12RecordsInteroperateWithDefault) {
  struct {
    EVP_CIPHER *seal;
    EVP_CIPHER *open;
  } const kLegs[] = {{ours_.get(), theirs_.get()},
                     {theirs_.get(), ours_.get()}};
  for (const auto &leg : kLegs) {
    SCOPED_TRACE(leg.seal == ours_.get() ? "awslc seals" : "default seals");
    TlsRecords seal(leg.seal, 1, ccm_key_, 8, 12);
    TlsRecords open(leg.open, 0, ccm_key_, 8, 12);
    Bytes record, out;
    for (unsigned char sequence = 0; sequence < 2; sequence++) {
      ASSERT_TRUE(seal.Run(plaintext_, &record));
      ASSERT_EQ(8 + plaintext_.size() + 8, record.size());
      // RFC 6655: the record's own IV field is the sequence number.
      EXPECT_EQ(Bytes({0, 0, 0, 0, 0, 0, 0, sequence}),
                Bytes(record.begin(), record.begin() + 8));
      ASSERT_TRUE(open.Run(record, &out));
      EXPECT_EQ(plaintext_, out);
    }
  }
  EXPECT_EQ(0ul, ERR_peek_error());
}

// Without the fixed field there is no nonce to put the sequence number in, only
// zeros or what an earlier IV left.
TEST_F(CcmTest, Tls12RecordNeedsFixedIv) {
  CipherCtxPtr ctx = Start(ours_.get(), 1, ccm_key_, {}, 8);
  ASSERT_TRUE(ctx);
  ASSERT_GT(
      EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_AEAD_SET_IVLEN, 12, nullptr), 0);
  Bytes record(8 + plaintext_.size());
  unsigned char aad[EVP_AEAD_TLS1_AAD_LEN] = {
      0,
      0,
      0,
      0,
      0,
      0,
      0,
      0,
      23,
      3,
      3,
      0,
      static_cast<unsigned char>(record.size())};
  ASSERT_GT(
      EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_AEAD_TLS1_AAD, sizeof(aad), aad),
      0);
  record.resize(record.size() + 8);
  int len = 0;
  EXPECT_FALSE(EVP_EncryptUpdate(ctx.get(), record.data(), &len, record.data(),
                                 static_cast<int>(record.size())));
  ERR_clear_error();
}

// RFC 6655 lets a peer fill the record's IV field with something other than the
// sequence number, so it is read from the record.
TEST_F(CcmTest, Tls12RecordReadsPeerIv) {
  const Bytes iv = {1, 2, 3, 4, 9, 9, 9, 9, 9, 9, 9, 9};
  const Bytes header = {0,
                        0,
                        0,
                        0,
                        0,
                        0,
                        0,
                        0,
                        23,
                        3,
                        3,
                        0,
                        static_cast<unsigned char>(plaintext_.size())};
  Bytes ciphertext, tag, out;
  CipherCtxPtr ctx = Start(theirs_.get(), 1, ccm_key_, iv, 8);
  ASSERT_TRUE(ctx);
  ASSERT_TRUE(DeclareLength(ctx.get(), plaintext_.size()));
  ASSERT_TRUE(AddAad(ctx.get(), header));
  ASSERT_TRUE(Stream(ctx.get(), plaintext_, {}, &ciphertext));
  ASSERT_TRUE(GetTag(ctx.get(), &tag, 8));

  Bytes record(iv.begin() + 4, iv.end());
  record.insert(record.end(), ciphertext.begin(), ciphertext.end());
  record.insert(record.end(), tag.begin(), tag.end());
  TlsRecords open(ours_.get(), 0, ccm_key_, 8, 12);
  ASSERT_TRUE(open.Run(record, &out));
  EXPECT_EQ(plaintext_, out);
}

// The AEAD whose TLS 1.2 records carry no IV, RFC 7905, and whose nonce AWS-LC
// takes only whole.
class ChaChaTest : public AeadTest {
 protected:
  void SetUp() override {
    AeadTest::SetUp();
    ours_ = Fetch("ChaCha20-Poly1305", kRequireAwslc);
    theirs_ = Fetch("ChaCha20-Poly1305", kRequireDefault);
    ASSERT_TRUE(ours_);
    ASSERT_TRUE(theirs_);
  }
};

TEST_F(ChaChaTest, Tls12RecordsInteroperateWithDefault) {
  struct {
    EVP_CIPHER *seal;
    EVP_CIPHER *open;
  } const kLegs[] = {{ours_.get(), theirs_.get()},
                     {theirs_.get(), ours_.get()}};
  for (const auto &leg : kLegs) {
    SCOPED_TRACE(leg.seal == ours_.get() ? "awslc seals" : "default seals");
    TlsRecords seal(leg.seal, 1, key_, 0, 0, iv_);
    TlsRecords open(leg.open, 0, key_, 0, 0, iv_);
    Bytes record, out;
    // The first record runs under the fixed IV itself, so it takes two to show
    // the sequence number.
    for (int i = 0; i < 2; i++) {
      ASSERT_TRUE(seal.Run(plaintext_, &record));
      ASSERT_EQ(plaintext_.size() + 16, record.size());
      ASSERT_TRUE(open.Run(record, &out));
      EXPECT_EQ(plaintext_, out);
    }
  }
  EXPECT_EQ(0ul, ERR_peek_error());
}

// The first record runs under the fixed IV itself, so a message may not.
TEST_F(ChaChaTest, KeepsRecordAndMessageIvsApart) {
  Bytes out;
  EXPECT_FALSE(
      Stream(Start(ours_.get(), 1, key_, {}).get(), plaintext_, {}, &out))
      << "default runs under a zero IV";

  TlsRecords record_first(ours_.get(), 1, key_, 0, 0, iv_);
  ASSERT_TRUE(record_first.Run(plaintext_, &out));
  EXPECT_FALSE(Stream(record_first.ctx(), plaintext_, {}, &out));

  TlsRecords message_first(ours_.get(), 1, key_, 0, 0, iv_);
  ASSERT_TRUE(Stream(message_first.ctx(), plaintext_, {}, &out));
  EXPECT_FALSE(message_first.Run(plaintext_, &out));
  ERR_clear_error();
}

// AWS-LC drops the message, or its tag, on an init that brings nothing, takes
// no input for the end of the message, and refuses a tag length while
// encrypting. OpenSSL carries on through all three.
TEST_F(ChaChaTest, CarriesOnWhereOpenSslDoes) {
  const auto init = [](EVP_CIPHER_CTX *ctx) {
    return EVP_EncryptInit_ex2(ctx, nullptr, nullptr, nullptr, nullptr);
  };
  const AeadCase &want = kAeadCases[3];
  Bytes out, tag;
  CipherCtxPtr ctx = Start(ours_.get(), 1, FromHex(want.key), iv_, 12);
  ASSERT_TRUE(ctx);
  EXPECT_EQ(12, EVP_CIPHER_CTX_get_tag_length(ctx.get()));
  ASSERT_TRUE(AddAad(ctx.get(), aad_));
  ASSERT_TRUE(init(ctx.get()));
  int len = 0;
  ASSERT_TRUE(EVP_EncryptUpdate(ctx.get(), nullptr, &len, nullptr, 0));
  ASSERT_TRUE(Stream(ctx.get(), plaintext_, {}, &out));
  ASSERT_TRUE(init(ctx.get()));
  ASSERT_TRUE(GetTag(ctx.get(), &tag));
  EXPECT_EQ(FromHex(want.ciphertext), out);
  EXPECT_EQ(FromHex(want.tag), tag);
}

// A record's IV comes from the caller's sequence number, so turning the context
// round repeats none.
TEST_F(ChaChaTest, OpensRecordsAfterTurningRound) {
  TlsRecords seal(theirs_.get(), 1, key_, 0, 0, iv_);
  Bytes record;
  ASSERT_TRUE(seal.Run(plaintext_, &record));

  CipherCtxPtr ctx = Start(ours_.get(), 1, key_, iv_);
  ASSERT_TRUE(ctx);
  ASSERT_TRUE(
      EVP_DecryptInit_ex2(ctx.get(), nullptr, nullptr, nullptr, nullptr));
  unsigned char aad[EVP_AEAD_TLS1_AAD_LEN] = {
      0,
      0,
      0,
      0,
      0,
      0,
      0,
      0,
      23,
      3,
      3,
      0,
      static_cast<unsigned char>(record.size())};
  ASSERT_GT(
      EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_AEAD_TLS1_AAD, sizeof(aad), aad),
      0);
  int len = 0;
  ASSERT_TRUE(EVP_DecryptUpdate(ctx.get(), record.data(), &len, record.data(),
                                static_cast<int>(record.size())));
  record.resize(len);
  EXPECT_EQ(plaintext_, record);
}

// A record's additional data goes into a buffer of exactly this size.
TEST_F(ChaChaTest, RefusesRecordAadOfAnotherLength) {
  CipherCtxPtr ctx = Start(ours_.get(), 1, key_, iv_);
  ASSERT_TRUE(ctx);
  Bytes aad(EVP_AEAD_TLS1_AAD_LEN + 1, 0);
  EXPECT_LE(EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_AEAD_TLS1_AAD,
                                static_cast<int>(aad.size()), aad.data()),
            0);
  EXPECT_EQ(1u, ProviderErrors(DrainErrors()).size());
}

// AWS-LC's service indicator never moves here, so each verdict is the one its
// EVP_AEAD path would give for the same key and IV.
TEST_F(AeadTest, ReportsFipsIndicatorByEntryPoint) {
  struct {
    const char *name;
    const char *cipher;
    int encrypt;
    size_t ivlen;
    bool give_iv;
    int approved;
  } const kCases[] = {
      {"decrypt", "AES-128-GCM", 0, 12, true, 1},
      {"encrypt under the caller's IV", "AES-128-GCM", 1, 12, true, 0},
      {"encrypt under a generated IV", "AES-256-GCM", 1, 12, false, 1},
      {"generated IV of another length", "AES-256-GCM", 1, 16, false, 0},
      {"192-bit key", "AES-192-GCM", 1, 12, false, 0},
      {"not a FIPS algorithm", "ChaCha20-Poly1305", 0, 12, true, 0},
  };
  for (const auto &c : kCases) {
    SCOPED_TRACE(c.name);
    CipherPtr cipher = Fetch(c.cipher, kRequireAwslc);
    ASSERT_TRUE(cipher);
    const Bytes key(EVP_CIPHER_get_key_length(cipher.get()), 0x2a);
    const Bytes iv(c.ivlen, 0x17);
    Bytes ciphertext, tag, out;
    CipherCtxPtr ctx = Start(cipher.get(), 1, key, iv);
    ASSERT_TRUE(ctx);
    ASSERT_TRUE(Stream(ctx.get(), plaintext_, {}, &ciphertext));
    ASSERT_TRUE(GetTag(ctx.get(), &tag));

    ctx = Start(cipher.get(), c.encrypt, key, c.give_iv ? iv : Bytes());
    ASSERT_TRUE(ctx);
    ASSERT_GT(EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_AEAD_SET_IVLEN,
                                  static_cast<int>(c.ivlen), nullptr),
              0);
    if (!c.encrypt) {
      ASSERT_TRUE(SetTag(ctx.get(), tag));
    }
    UnapprovedCallCounter counter(libctx());
    ASSERT_TRUE(
        Stream(ctx.get(), c.encrypt ? plaintext_ : ciphertext, {}, &out));
    EXPECT_EQ(kFipsBuild && c.approved, FipsIndicator(ctx.get()));
    EXPECT_EQ(kFipsBuild && !c.approved, counter.count());
  }

  TlsRecords seal(ours_.get(), 1, key_);
  Bytes record;
  ASSERT_TRUE(seal.Run(plaintext_, &record));
  EXPECT_EQ(kFipsBuild, FipsIndicator(seal.ctx()));

  // Two contexts now count through the same IVs.
  CipherCtxPtr copy(EVP_CIPHER_CTX_new());
  ASSERT_TRUE(copy);
  ASSERT_TRUE(EVP_CIPHER_CTX_copy(copy.get(), seal.ctx()));
  unsigned char explicit_iv[8];
  ASSERT_GT(EVP_CIPHER_CTX_ctrl(copy.get(), EVP_CTRL_GCM_IV_GEN,
                                sizeof(explicit_iv), explicit_iv),
            0);
  ASSERT_TRUE(Stream(copy.get(), plaintext_, {}, &record));
  EXPECT_EQ(0, FipsIndicator(copy.get()));
}

TEST_F(AeadTest, VetoWithholdsTag) {
  if (!kFipsBuild) {
    GTEST_SKIP() << "only a FIPS build consults the indicator callback";
  }
  Bytes out, tag;
  CipherCtxPtr ctx = Start(ours_.get(), 1, key_, iv_);
  ASSERT_TRUE(ctx);
  {
    UnapprovedCallCounter vetoed(libctx(), 0);
    EXPECT_FALSE(Stream(ctx.get(), plaintext_, {}, &out));
  }
  EXPECT_FALSE(GetTag(ctx.get(), &tag));
  ASSERT_TRUE(
      EVP_EncryptInit_ex2(ctx.get(), nullptr, nullptr, nullptr, nullptr));
  EXPECT_FALSE(GetTag(ctx.get(), &tag));
}

TEST_F(AeadTest, DuplicatesMidMessage) {
  // An IV too long for the buffer AWS-LC embeds in its context.
  const Bytes iv(20, 0x17);
  CipherCtxPtr ctx = Start(ours_.get(), 1, key_, iv);
  ASSERT_TRUE(ctx);
  ASSERT_TRUE(AddAad(ctx.get(), aad_));
  CipherCtxPtr copy(EVP_CIPHER_CTX_new());
  ASSERT_TRUE(copy);
  ASSERT_TRUE(EVP_CIPHER_CTX_copy(copy.get(), ctx.get()));

  Bytes outs[2], tags[2], copied_iv;
  EVP_CIPHER_CTX *const contexts[] = {ctx.get(), copy.get()};
  for (size_t i = 0; i < 2; i++) {
    ASSERT_TRUE(Stream(contexts[i], plaintext_, {}, &outs[i]));
    ASSERT_TRUE(GetTag(contexts[i], &tags[i]));
  }
  ASSERT_TRUE(GetIv(copy.get(), &copied_iv));
  EXPECT_EQ(iv, copied_iv);
  EXPECT_EQ(outs[0], outs[1]);
  EXPECT_EQ(tags[0], tags[1]);
}

// OSSL_PARAM_get_octet_string_ptr hands on a NULL that has a size.
TEST_F(AeadTest, RefusesNullOctets) {
  for (const char *key :
       {OSSL_CIPHER_PARAM_AEAD_TAG, OSSL_CIPHER_PARAM_AEAD_TLS1_AAD,
        OSSL_CIPHER_PARAM_AEAD_TLS1_IV_FIXED,
        OSSL_CIPHER_PARAM_AEAD_TLS1_SET_IV_INV}) {
    SCOPED_TRACE(key);
    CipherCtxPtr ctx = Start(ours_.get(), 0, key_, {});
    ASSERT_TRUE(ctx);
    Bytes fixed(4, 0x01);
    ASSERT_GT(EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_IV_FIXED, 4,
                                  fixed.data()),
              0);
    const size_t size =
        key == std::string(OSSL_CIPHER_PARAM_AEAD_TLS1_AAD) ? 13 : 8;
    const OSSL_PARAM params[] = {
        OSSL_PARAM_construct_octet_string(key, nullptr, size),
        OSSL_PARAM_construct_end()};
    EXPECT_FALSE(EVP_CIPHER_CTX_set_params(ctx.get(), params));
    EXPECT_EQ(1u, ProviderErrors(DrainErrors()).size());
  }
}

// EVP always claims room for the input, so only a caller of the slot itself can
// be short.
TEST_F(AeadTest, RefusesShortOutput) {
  int no_store = 0;
  const OSSL_ALGORITHM *algorithm =
      OSSL_PROVIDER_query_operation(awslc(), OSSL_OP_CIPHER, &no_store);
  while (algorithm->algorithm_names != nullptr &&
         std::string(algorithm->algorithm_names).find("AES-256-GCM") != 0) {
    algorithm++;
  }
  ASSERT_NE(nullptr, algorithm->algorithm_names);
  OSSL_FUNC_cipher_newctx_fn *newctx = nullptr;
  OSSL_FUNC_cipher_freectx_fn *freectx = nullptr;
  OSSL_FUNC_cipher_encrypt_init_fn *init = nullptr;
  OSSL_FUNC_cipher_update_fn *update = nullptr;
  for (const OSSL_DISPATCH *slot = algorithm->implementation;
       slot->function_id != 0; slot++) {
    switch (slot->function_id) {
      case OSSL_FUNC_CIPHER_NEWCTX:
        newctx = OSSL_FUNC_cipher_newctx(slot);
        break;
      case OSSL_FUNC_CIPHER_FREECTX:
        freectx = OSSL_FUNC_cipher_freectx(slot);
        break;
      case OSSL_FUNC_CIPHER_ENCRYPT_INIT:
        init = OSSL_FUNC_cipher_encrypt_init(slot);
        break;
      case OSSL_FUNC_CIPHER_UPDATE:
        update = OSSL_FUNC_cipher_update(slot);
        break;
      default:
        break;
    }
  }
  ASSERT_TRUE(newctx != nullptr && freectx != nullptr && init != nullptr &&
              update != nullptr);

  void *ctx = newctx(OSSL_PROVIDER_get0_provider_ctx(awslc()));
  ASSERT_NE(nullptr, ctx);
  EXPECT_TRUE(
      init(ctx, key_.data(), key_.size(), iv_.data(), iv_.size(), nullptr));
  Bytes out(plaintext_.size(), 0xee);
  size_t len = 0;
  EXPECT_FALSE(update(ctx, out.data(), &len, plaintext_.size() - 1,
                      plaintext_.data(), plaintext_.size()));
  EXPECT_EQ(Bytes(plaintext_.size(), 0xee), out);
  EXPECT_TRUE(update(ctx, out.data(), &len, plaintext_.size(),
                     plaintext_.data(), plaintext_.size()));
  EXPECT_EQ(plaintext_.size(), len);
  freectx(ctx);
  const std::vector<ErrorRecord> ours = ProviderErrors(DrainErrors());
  ASSERT_EQ(1u, ours.size());
  EXPECT_EQ((unsigned long)AWSLC_PROV_R_OUTPUT_BUFFER_TOO_SMALL,
            ours[0].reason());
}

}  // namespace
}  // namespace awslc_provider_test
