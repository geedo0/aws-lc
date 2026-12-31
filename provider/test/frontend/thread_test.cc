// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

// What OpenSSL lets an application share between threads: fetched algorithms,
// keys, and contexts it only copies. Build with TSAN=1 to detect races; without
// it, these see only a wrong result or a crash.

#include "test/frontend/operations/kdfs/kdfs_test.h"
#include "test/frontend/operations/mlkem_test.h"
#include "test/test_fixture.h"

#include <atomic>
#include <functional>
#include <thread>

namespace awslc_provider_test {
namespace {

// Runs |body| on several threads, released together so that their first calls
// overlap.
void RunTogether(const std::function<void()> &body) {
  constexpr int kThreads = 4;
  std::atomic<int> starting{kThreads};
  std::vector<std::thread> threads;
  for (int i = 0; i < kThreads; i++) {
    threads.emplace_back([&] {
      starting--;
      while (starting > 0) {
        std::this_thread::yield();
      }
      body();
      ERR_clear_error();
    });
  }
  for (std::thread &thread : threads) {
    thread.join();
  }
}

const Bytes kInput(100, 0x5a);

class ThreadTest : public KdfTest {};

Bytes FinishDigest(EVP_MD_CTX *ctx) {
  Bytes out(EVP_MAX_MD_SIZE);
  unsigned int len = 0;
  if (ctx == nullptr || !EVP_DigestUpdate(ctx, kInput.data(), kInput.size()) ||
      !EVP_DigestFinal_ex(ctx, out.data(), &len)) {
    return {};
  }
  out.resize(len);
  return out;
}

Bytes FinishSeal(EVP_CIPHER_CTX *ctx) {
  Bytes out(kInput.size() + 16);
  int len = 0;
  int final_len = 0;
  if (ctx == nullptr ||
      !EVP_EncryptUpdate(ctx, out.data(), &len, kInput.data(),
                         static_cast<int>(kInput.size())) ||
      !EVP_EncryptFinal_ex(ctx, out.data() + len, &final_len) ||
      !EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, 16,
                           out.data() + kInput.size())) {
    return {};
  }
  return out;
}

TEST_F(ThreadTest, ShareAlgorithmsAndCopyContexts) {
  MdPtr md(EVP_MD_fetch(libctx(), "SHA2-256", kRequireAwslc));
  CipherPtr gcm(EVP_CIPHER_fetch(libctx(), "AES-256-GCM", kRequireAwslc));
  KdfPtr hkdf = Fetch("HKDF", kRequireAwslc);
  ASSERT_TRUE(md);
  ASSERT_TRUE(gcm);
  ASSERT_TRUE(hkdf);

  const Bytes key(32, 1);
  const Bytes iv(12, 2);
  KdfParams params;
  params.Utf8(OSSL_KDF_PARAM_DIGEST, "SHA2-256")
      .Octets(OSSL_KDF_PARAM_KEY, key);
  const OSSL_PARAM *kdf_params = params.get();
  MdCtxPtr md_ctx(EVP_MD_CTX_new());
  CipherCtxPtr gcm_ctx(EVP_CIPHER_CTX_new());
  KdfCtxPtr kdf_ctx(EVP_KDF_CTX_new(hkdf.get()));
  ASSERT_TRUE(EVP_DigestInit_ex2(md_ctx.get(), md.get(), nullptr));
  ASSERT_TRUE(EVP_EncryptInit_ex2(gcm_ctx.get(), gcm.get(), key.data(),
                                  iv.data(), nullptr));
  ASSERT_TRUE(EVP_KDF_CTX_set_params(kdf_ctx.get(), kdf_params));

  RunTogether([&] {
    MdCtxPtr own_md(EVP_MD_CTX_new());
    CipherCtxPtr own_gcm(EVP_CIPHER_CTX_new());
    KdfCtxPtr own_kdf(EVP_KDF_CTX_new(hkdf.get()));
    ASSERT_TRUE(EVP_DigestInit_ex2(own_md.get(), md.get(), nullptr));
    ASSERT_TRUE(EVP_EncryptInit_ex2(own_gcm.get(), gcm.get(), key.data(),
                                    iv.data(), nullptr));
    ASSERT_TRUE(EVP_KDF_CTX_set_params(own_kdf.get(), kdf_params));
    const Bytes digest_out = FinishDigest(own_md.get());
    const Bytes sealed_out = FinishSeal(own_gcm.get());
    const Bytes derived_out = Derive(own_kdf.get(), nullptr, 48);
    EXPECT_FALSE(digest_out.empty());
    EXPECT_FALSE(sealed_out.empty());
    EXPECT_FALSE(derived_out.empty());

    MdCtxPtr md_copy(EVP_MD_CTX_dup(md_ctx.get()));
    CipherCtxPtr gcm_copy(EVP_CIPHER_CTX_dup(gcm_ctx.get()));
    KdfCtxPtr kdf_copy(EVP_KDF_CTX_dup(kdf_ctx.get()));
    EXPECT_EQ(digest_out, FinishDigest(md_copy.get()));
    EXPECT_EQ(sealed_out, FinishSeal(gcm_copy.get()));
    EXPECT_EQ(derived_out, Derive(kdf_copy.get(), nullptr, 48));
  });
}

class ThreadKeyTest : public MlKemTest,
                      public ::testing::WithParamInterface<const char *> {
 protected:
  // Whether awslc works with |key|.
  bool Use(EVP_PKEY *key) {
    if (EVP_PKEY_is_a(key, "X25519")) {
      const Bytes secret = Derive(key, key, kRequireAwslc);
      return !secret.empty() && secret == Derive(key, key, kRequireDefault);
    }
    if (EVP_PKEY_is_a(key, kMlKem)) {
      return AgreesAcross(key, kRequireAwslc, kRequireAwslc);
    }
    // Ed25519 and ML-DSA hash the message themselves.
    const char *md = EVP_PKEY_is_a(key, "RSA") || EVP_PKEY_is_a(key, "EC")
                         ? "SHA2-256"
                         : nullptr;
    MdCtxPtr sign(EVP_MD_CTX_new());
    MdCtxPtr verify(EVP_MD_CTX_new());
    Bytes sig(static_cast<size_t>(EVP_PKEY_get_size(key)));
    size_t len = sig.size();
    return EVP_DigestSignInit_ex(sign.get(), nullptr, md, libctx(),
                                 kRequireAwslc, key, nullptr) > 0 &&
           EVP_DigestSign(sign.get(), sig.data(), &len, kInput.data(),
                          kInput.size()) > 0 &&
           EVP_DigestVerifyInit_ex(verify.get(), nullptr, md, libctx(),
                                   kRequireAwslc, key, nullptr) > 0 &&
           EVP_DigestVerify(verify.get(), sig.data(), len, kInput.data(),
                            kInput.size()) == 1;
  }
};

// The first use of a default-origin key by awslc imports it, so each thread can
// find the key untranslated.
TEST_P(ThreadKeyTest, TranslateOneKeyTogether) {
  char group[] = "P-256";
  const OSSL_PARAM curve[] = {
      OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, group, 0),
      OSSL_PARAM_construct_end()};
  const bool ec = std::string(GetParam()) == "EC";
  PkeyPtr key =
      Keygen(GetParam(), kRequireDefault, ec ? curve : nullptr, nullptr);
  ASSERT_TRUE(key);

  RunTogether([&] { EXPECT_TRUE(Use(key.get())); });
}

INSTANTIATE_TEST_SUITE_P(
    KeyTypes, ThreadKeyTest,
    ::testing::Values("RSA", "EC", "ED25519", "ML-DSA-65", "X25519", kMlKem),
    [](const ::testing::TestParamInfo<const char *> &info) {
      return TestName(info.param);
    });

// Copies of a signature context share the approval verdict their finals record.
// SHA-1 signing is unapproved, so each final writes it.
TEST_F(ThreadTest, CopiesOfASignatureContextRecordOneVerdict) {
  PkeyPtr key(EVP_PKEY_Q_keygen(libctx(), kRequireAwslc, "EC", "P-256"));
  MdCtxPtr parent(EVP_MD_CTX_new());
  ASSERT_TRUE(key);
  ASSERT_GT(EVP_DigestSignInit_ex(parent.get(), nullptr, "SHA1", libctx(),
                                  kRequireAwslc, key.get(), nullptr),
            0);
  ASSERT_TRUE(EVP_DigestSignUpdate(parent.get(), kInput.data(), kInput.size()));

  RunTogether([&] {
    // Enough finals that some overlap.
    for (int i = 0; i < 20; i++) {
      MdCtxPtr copy(EVP_MD_CTX_dup(parent.get()));
      Bytes sig(static_cast<size_t>(EVP_PKEY_get_size(key.get())));
      size_t len = sig.size();
      ASSERT_TRUE(copy);
      EXPECT_GT(EVP_DigestSignFinal(copy.get(), sig.data(), &len), 0);
    }
  });
  EXPECT_EQ(0, FipsIndicator(EVP_MD_CTX_get_pkey_ctx(parent.get())));
}

}  // namespace
}  // namespace awslc_provider_test
