// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

#include "test/frontend/operations/ecx_test.h"

#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/x509.h>

#include <string.h>

#include <algorithm>
#include <memory>
#include <set>
#include <string>
#include <vector>

#include "boundary.h"

namespace awslc_provider_test {
namespace {

constexpr char kEd25519ph[] = "ED25519ph";

struct SignatureDeleter {
  void operator()(EVP_SIGNATURE *signature) const {
    EVP_SIGNATURE_free(signature);
  }
};
struct X509Deleter {
  void operator()(X509 *x509) const { X509_free(x509); }
};
using SignaturePtr = std::unique_ptr<EVP_SIGNATURE, SignatureDeleter>;
using X509Ptr = std::unique_ptr<X509, X509Deleter>;

// The public entry point a signature goes through.
enum class Entry {
  kDigestSign,   // EVP_DigestSign, EVP_DigestVerify
  kSignMessage,  // EVP_PKEY_{sign,verify}_message_init
  kSign,         // EVP_PKEY_{sign,verify}_init_ex2
};

struct Case {
  Entry entry;
  const char *algorithm;
  const char *instance;
  const char *context;
};

std::string Describe(const Case &c) {
  static const char *const kEntries[] = {"DigestSign", "SignMessage", "Sign"};
  return std::string(kEntries[static_cast<int>(c.entry)]) + " " + c.algorithm +
         " instance=" + (c.instance == nullptr ? "-" : c.instance) +
         " context=" + (c.context == nullptr ? "-" : c.context);
}

class Ed25519SignatureTest : public EcxTest {
 protected:
  PkeyPtr GenerateKey(const char *propq, int *fips_indicator = nullptr) {
    return Generate(propq, fips_indicator, kEd25519);
  }

  static ParamsPtr CtxParams(const Case &c) {
    ParamBldPtr bld(OSSL_PARAM_BLD_new());
    if (!bld ||
        (c.instance != nullptr &&
         !OSSL_PARAM_BLD_push_utf8_string(
             bld.get(), OSSL_SIGNATURE_PARAM_INSTANCE, c.instance, 0)) ||
        (c.context != nullptr &&
         !OSSL_PARAM_BLD_push_octet_string(bld.get(),
                                           OSSL_SIGNATURE_PARAM_CONTEXT_STRING,
                                           c.context, strlen(c.context)))) {
      return nullptr;
    }
    return ParamsPtr(OSSL_PARAM_BLD_to_param(bld.get()));
  }

  // The message, or its SHA-512 digest where |c|'s entry point takes one.
  Bytes Input(const Case &c) {
    static const char kMessage[] = "an Ed25519 message";
    Bytes message(kMessage, kMessage + sizeof(kMessage) - 1);
    if (c.entry != Entry::kSign) {
      return message;
    }
    Bytes digest(64);
    size_t len = 0;
    EXPECT_TRUE(EVP_Q_digest(libctx(), "SHA2-512", kRequireDefault,
                             message.data(), message.size(), digest.data(),
                             &len));
    return digest;
  }

  // An operation of |c| initialized to sign or verify. |md_ctx| owns the
  // returned context for kDigestSign, and |pctx| otherwise.
  EVP_PKEY_CTX *Init(const Case &c, EVP_PKEY *key, const char *propq, bool sign,
                     MdCtxPtr *md_ctx, PkeyCtxPtr *pctx,
                     const OSSL_PARAM *params = nullptr) {
    ParamsPtr own = CtxParams(c);
    if (params == nullptr) {
      params = own.get();
    }
    if (c.entry == Entry::kDigestSign) {
      EVP_PKEY_CTX *ctx = nullptr;
      md_ctx->reset(EVP_MD_CTX_new());
      auto *init = sign ? EVP_DigestSignInit_ex : EVP_DigestVerifyInit_ex;
      return init(md_ctx->get(), &ctx, nullptr, libctx(), propq, key, params) ==
                     1
                 ? ctx
                 : nullptr;
    }
    SignaturePtr algorithm(EVP_SIGNATURE_fetch(libctx(), c.algorithm, propq));
    pctx->reset(EVP_PKEY_CTX_new_from_pkey(libctx(), key, propq));
    if (!algorithm || !*pctx) {
      return nullptr;
    }
    auto *init =
        c.entry == Entry::kSignMessage
            ? (sign ? EVP_PKEY_sign_message_init : EVP_PKEY_verify_message_init)
            : (sign ? EVP_PKEY_sign_init_ex2 : EVP_PKEY_verify_init_ex2);
    return init(pctx->get(), algorithm.get(), params) == 1 ? pctx->get()
                                                           : nullptr;
  }

  // |c|'s signature by |key|, or empty.
  Bytes Sign(const Case &c, EVP_PKEY *key, const char *propq,
             std::string *provider = nullptr, int *fips_indicator = nullptr) {
    MdCtxPtr md_ctx;
    PkeyCtxPtr pctx;
    EVP_PKEY_CTX *ctx = Init(c, key, propq, /*sign=*/true, &md_ctx, &pctx);
    const Bytes input = Input(c);
    Bytes sig(64);
    size_t len = sig.size();
    if (ctx == nullptr ||
        (md_ctx ? EVP_DigestSign(md_ctx.get(), sig.data(), &len, input.data(),
                                 input.size())
                : EVP_PKEY_sign(ctx, sig.data(), &len, input.data(),
                                input.size())) != 1) {
      return {};
    }
    if (provider != nullptr) {
      *provider = ProviderOf(ctx);
    }
    if (fips_indicator != nullptr) {
      *fips_indicator = FipsIndicator(ctx);
    }
    sig.resize(len);
    return sig;
  }

  int Verify(const Case &c, EVP_PKEY *key, const char *propq, const Bytes &sig,
             std::string *provider = nullptr, int *fips_indicator = nullptr) {
    MdCtxPtr md_ctx;
    PkeyCtxPtr pctx;
    EVP_PKEY_CTX *ctx = Init(c, key, propq, /*sign=*/false, &md_ctx, &pctx);
    const Bytes input = Input(c);
    if (ctx == nullptr) {
      return -1;
    }
    const int ret = md_ctx
                        ? EVP_DigestVerify(md_ctx.get(), sig.data(), sig.size(),
                                           input.data(), input.size())
                        : EVP_PKEY_verify(ctx, sig.data(), sig.size(),
                                          input.data(), input.size());
    if (provider != nullptr) {
      *provider = ProviderOf(ctx);
    }
    if (fips_indicator != nullptr) {
      *fips_indicator = FipsIndicator(ctx);
    }
    return ret;
  }
};

// Every entry point and instance the two rows serve. Ed25519 is deterministic,
// so equal signatures prove the instance, the context string, and whether the
// input was hashed all reached AWS-LC.
constexpr Case kServed[] = {
    {Entry::kDigestSign, kEd25519, nullptr, nullptr},
    {Entry::kDigestSign, kEd25519, "Ed25519ph", "context"},
    {Entry::kSignMessage, kEd25519, nullptr, nullptr},
    {Entry::kSign, kEd25519, "Ed25519ph", "context"},
    {Entry::kSignMessage, kEd25519ph, nullptr, "context"},
    {Entry::kSign, kEd25519ph, nullptr, "context"},
};

TEST_F(Ed25519SignatureTest, InteroperatesWithDefaultByEntryPoint) {
  UnapprovedCallCounter unapproved(libctx());
  int indicator = -1;
  PkeyPtr ours = GenerateKey(kRequireAwslc, &indicator);
  PkeyPtr theirs = GenerateKey(kRequireDefault);
  ASSERT_TRUE(ours);
  ASSERT_TRUE(theirs);
  EXPECT_EQ(kFipsBuild, indicator);

  for (const Case &c : kServed) {
    SCOPED_TRACE(Describe(c));
    // Each provider signs with a key the other generated.
    std::string provider;
    indicator = -1;
    Bytes sig = Sign(c, theirs.get(), kRequireAwslc, &provider, &indicator);
    ASSERT_EQ(64u, sig.size());
    EXPECT_EQ(kProviderName, provider);
    EXPECT_EQ(kFipsBuild, indicator);
    EXPECT_EQ(Sign(c, theirs.get(), kRequireDefault), sig);

    sig = Sign(c, ours.get(), kRequireDefault, &provider);
    EXPECT_EQ("default", provider);
    indicator = -1;
    EXPECT_EQ(1,
              Verify(c, ours.get(), kRequireAwslc, sig, &provider, &indicator));
    EXPECT_EQ(kProviderName, provider);
    EXPECT_EQ(kFipsBuild, indicator);

    ERR_clear_error();
    sig[0] ^= 1;
    EXPECT_EQ(0, Verify(c, ours.get(), kRequireAwslc, sig));
    const std::vector<ErrorRecord> errors = ProviderErrors(DrainErrors());
    ASSERT_EQ(1u, errors.size());
    EXPECT_NE(std::string::npos, errors[0].data.find("INVALID_SIGNATURE"))
        << errors[0].data;
  }
  EXPECT_EQ(0, unapproved.count());
}

// An instance or context string that cannot be honored must not turn into a
// plain Ed25519 signature.
TEST_F(Ed25519SignatureTest, RefusesWhatItCannotHonor) {
  PkeyPtr key = GenerateKey(kRequireAwslc);
  ASSERT_TRUE(key);
  const struct {
    Case c;
    const char *names;
  } kRefused[] = {
      {{Entry::kDigestSign, kEd25519, "Ed25519ctx", "context"},
       OSSL_SIGNATURE_PARAM_INSTANCE},
      {{Entry::kDigestSign, kEd25519, nullptr, "context"},
       OSSL_SIGNATURE_PARAM_CONTEXT_STRING},
      {{Entry::kSignMessage, kEd25519, "Ed25519ph", nullptr},
       OSSL_SIGNATURE_PARAM_INSTANCE},
      {{Entry::kSignMessage, kEd25519ph, "Ed25519", nullptr},
       OSSL_SIGNATURE_PARAM_INSTANCE},
      {{Entry::kSign, kEd25519, nullptr, nullptr},
       OSSL_SIGNATURE_PARAM_INSTANCE},
  };
  for (const auto &refused : kRefused) {
    SCOPED_TRACE(Describe(refused.c));
    ERR_clear_error();
    EXPECT_TRUE(Sign(refused.c, key.get(), kRequireAwslc).empty());
    const std::vector<ErrorRecord> errors = ProviderErrors(DrainErrors());
    ASSERT_EQ(1u, errors.size());
    EXPECT_EQ((unsigned long)AWSLC_PROV_R_INVALID_PARAMETER,
              errors[0].reason());
    EXPECT_EQ(refused.names, errors[0].data);
  }

  MdCtxPtr ctx(EVP_MD_CTX_new());
  ASSERT_TRUE(ctx);
  EXPECT_NE(1, EVP_DigestSignInit_ex(ctx.get(), nullptr, "SHA2-512", libctx(),
                                     kRequireAwslc, key.get(), nullptr));
}

// The lengths AWS-LC's fixed-size Ed25519ph functions cannot check.
TEST_F(Ed25519SignatureTest, BoundsBuffers) {
  PkeyPtr key = GenerateKey(kRequireAwslc);
  ASSERT_TRUE(key);
  const Case ph = {Entry::kSign, kEd25519ph, nullptr, nullptr};
  MdCtxPtr md_ctx;
  PkeyCtxPtr sign, verify;
  ASSERT_NE(nullptr, Init(ph, key.get(), kRequireAwslc, true, &md_ctx, &sign));
  ASSERT_NE(nullptr,
            Init(ph, key.get(), kRequireAwslc, false, &md_ctx, &verify));
  const Bytes digest = Input(ph);

  size_t len = 0;
  EXPECT_EQ(1, EVP_PKEY_sign(sign.get(), nullptr, &len, digest.data(),
                             digest.size()));
  EXPECT_EQ(64u, len);

  Bytes sig(64, 0xa5);
  len = 63;
  EXPECT_NE(1, EVP_PKEY_sign(sign.get(), sig.data(), &len, digest.data(),
                             digest.size()));
  EXPECT_EQ(Bytes(64, 0xa5), sig);
  len = sig.size();
  EXPECT_NE(1, EVP_PKEY_sign(sign.get(), sig.data(), &len, digest.data(), 63));
  EXPECT_EQ(Bytes(64, 0xa5), sig);

  ASSERT_EQ(1, EVP_PKEY_sign(sign.get(), sig.data(), &len, digest.data(),
                             digest.size()));
  EXPECT_NE(1, EVP_PKEY_verify(verify.get(), sig.data(), 63, digest.data(),
                               digest.size()));
  EXPECT_NE(1, EVP_PKEY_verify(verify.get(), sig.data(), sig.size(),
                               digest.data(), 63));

  // One byte past RFC 8032's limit, then a length with no data behind it.
  Bytes context(256);
  for (void *data : {static_cast<void *>(context.data()), (void *)nullptr}) {
    const OSSL_PARAM params[] = {
        OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING,
                                          data, data == nullptr ? 8 : 256),
        OSSL_PARAM_construct_end()};
    PkeyCtxPtr refused;
    ERR_clear_error();
    EXPECT_EQ(nullptr, Init(ph, key.get(), kRequireAwslc, true, &md_ctx,
                            &refused, params));
    EXPECT_FALSE(ProviderErrors(DrainErrors()).empty());
  }
}

// X.509 takes the AlgorithmIdentifier from the signer and names no digest.
TEST_F(Ed25519SignatureTest, SignsCertificateThatDefaultVerifies) {
  PkeyPtr key = GenerateKey(kRequireAwslc);
  ASSERT_TRUE(key);
  X509Ptr cert(X509_new_ex(libctx(), kRequireAwslc));
  ASSERT_TRUE(cert);
  ASSERT_TRUE(X509_gmtime_adj(X509_getm_notBefore(cert.get()), 0));
  ASSERT_TRUE(X509_gmtime_adj(X509_getm_notAfter(cert.get()), 3600));
  ASSERT_TRUE(X509_set_pubkey(cert.get(), key.get()));
  ASSERT_GT(X509_sign(cert.get(), key.get(), nullptr), 0);

  // Ed25519ph has no AlgorithmIdentifier of its own, so signing under it fails
  // rather than yielding a certificate no verifier can check.
  MdCtxPtr md_ctx;
  PkeyCtxPtr pctx;
  const Case ph = {Entry::kDigestSign, kEd25519, "Ed25519ph", nullptr};
  X509Ptr unsigned_cert(X509_dup(cert.get()));
  ASSERT_TRUE(unsigned_cert);
  ASSERT_NE(nullptr, Init(ph, key.get(), kRequireAwslc, true, &md_ctx, &pctx));
  ERR_clear_error();
  EXPECT_LE(X509_sign_ctx(unsigned_cert.get(), md_ctx.get()), 0);
  const std::vector<ErrorRecord> errors = ProviderErrors(DrainErrors());
  ASSERT_EQ(1u, errors.size());
  EXPECT_EQ(OSSL_SIGNATURE_PARAM_ALGORITHM_ID, errors[0].data);

  unsigned char *der = nullptr;
  const int der_len = i2d_X509(cert.get(), &der);
  ASSERT_GT(der_len, 0);
  X509 *parsed = X509_new_ex(libctx(), kRequireDefault);
  const unsigned char *in = der;
  const bool ok = d2i_X509(&parsed, &in, der_len) != nullptr;
  OPENSSL_free(der);
  ASSERT_TRUE(ok);
  X509Ptr theirs(parsed);
  EXPECT_EQ(NID_ED25519, X509_get_signature_nid(theirs.get()));
  PkeyPtr their_key =
      CopyInto(key.get(), kEd25519, kRequireDefault, EVP_PKEY_PUBLIC_KEY);
  ASSERT_TRUE(their_key);
  EXPECT_EQ(1, X509_verify(theirs.get(), their_key.get()));
}

TEST_F(Ed25519SignatureTest, DeclaresCtxParamsByEntryPoint) {
  PkeyPtr key = GenerateKey(kRequireAwslc);
  ASSERT_TRUE(key);
  const std::set<std::string> kFixed = {OSSL_SIGNATURE_PARAM_CONTEXT_STRING};
  const std::set<std::string> kSettable = {OSSL_SIGNATURE_PARAM_INSTANCE,
                                           OSSL_SIGNATURE_PARAM_CONTEXT_STRING};
  const struct {
    Case c;
    std::set<std::string> settable;
  } kDeclared[] = {
      {{Entry::kDigestSign, kEd25519, nullptr, nullptr}, kSettable},
      {{Entry::kSign, kEd25519, nullptr, nullptr}, kSettable},
      {{Entry::kSignMessage, kEd25519, nullptr, nullptr}, kFixed},
      {{Entry::kSign, kEd25519ph, nullptr, nullptr}, kFixed},
  };
  for (const auto &expect : kDeclared) {
    SCOPED_TRACE(Describe(expect.c));
    MdCtxPtr md_ctx;
    PkeyCtxPtr pctx;
    EVP_PKEY_CTX *ctx =
        Init(expect.c, key.get(), kRequireAwslc, true, &md_ctx, &pctx);
    ASSERT_NE(nullptr, ctx);
    EXPECT_EQ(expect.settable, Names(EVP_PKEY_CTX_settable_params(ctx)));
    EXPECT_EQ(
        (std::set<std::string>{OSSL_SIGNATURE_PARAM_ALGORITHM_ID,
                               OSSL_SIGNATURE_PARAM_FIPS_APPROVED_INDICATOR}),
        Names(EVP_PKEY_CTX_gettable_params(ctx)));
  }
}

// A duplicate, and a context reinitialized without a key, keep the key,
// instance, and context string.
TEST_F(Ed25519SignatureTest, DuplicatesAndReinitializesCtx) {
  PkeyPtr key = GenerateKey(kRequireAwslc);
  ASSERT_TRUE(key);
  const Case &c = kServed[1];
  const Bytes expected = Sign(c, key.get(), kRequireDefault);
  const Bytes input = Input(c);
  MdCtxPtr ctx;
  PkeyCtxPtr unused;
  ASSERT_NE(nullptr, Init(c, key.get(), kRequireAwslc, true, &ctx, &unused));

  MdCtxPtr dup(EVP_MD_CTX_new());
  ASSERT_TRUE(dup);
  ASSERT_TRUE(EVP_MD_CTX_copy_ex(dup.get(), ctx.get()));
  Bytes sig(64);
  size_t len = sig.size();
  ASSERT_EQ(1, EVP_DigestSign(ctx.get(), sig.data(), &len, input.data(),
                              input.size()));
  ASSERT_EQ(1,
            EVP_DigestSignInit(ctx.get(), nullptr, nullptr, nullptr, nullptr));
  for (EVP_MD_CTX *signer : {ctx.get(), dup.get()}) {
    std::fill(sig.begin(), sig.end(), 0);
    len = sig.size();
    ASSERT_EQ(1, EVP_DigestSign(signer, sig.data(), &len, input.data(),
                                input.size()));
    EXPECT_EQ(expected, sig);
  }
}

}  // namespace
}  // namespace awslc_provider_test
