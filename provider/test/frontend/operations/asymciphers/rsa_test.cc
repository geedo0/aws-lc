// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

#include "test/frontend/operations/rsa_test.h"

#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/indicator.h>
#include <openssl/params.h>
#include <openssl/rsa.h>
#include <openssl/tls1.h>

#include <algorithm>
#include <set>
#include <string>
#include <utility>
#include <vector>

#include "boundary.h"

namespace awslc_provider_test {
namespace {

// The modulus length of the 2048-bit test key.
constexpr size_t kModulusLen = 256;
constexpr size_t kPremasterLen = 48;
constexpr unsigned char kCanary = 0xa5;

// Control strings, applied as `openssl pkeyutl -pkeyopt` applies them.
using Options = std::vector<std::pair<std::string, std::string>>;

const Options kPkcs1 = {{"rsa_padding_mode", "pkcs1"}};
const Options kRaw = {{"rsa_padding_mode", "none"}};
const Options kOaep = {{"rsa_padding_mode", "oaep"}};
// Every OAEP parameter, each unlike its default, and all ahead of the padding
// mode, which AWS-LC would refuse.
const Options kOaepParams = {{"rsa_oaep_label", "6c6162656c"},
                             {"rsa_mgf1_md", "SHA2-512"},
                             {"rsa_oaep_md", "SHA2-256"},
                             {"rsa_padding_mode", "oaep"}};

struct NamedOptions {
  const char *name;
  const Options &options;
};

// |head|, then |fill| up to |tail| at the end of a block of |kModulusLen|.
Bytes Block(const Bytes &head, unsigned char fill, const Bytes &tail) {
  Bytes out(kModulusLen, fill);
  std::copy(head.begin(), head.end(), out.begin());
  std::copy(tail.begin(), tail.end(), out.end() - tail.size());
  return out;
}

class RsaAsymCipherTest : public RsaTest {
 protected:
  // A context to encrypt with |key|, or decrypt, by the provider |propq| names.
  PkeyCtxPtr Init(EVP_PKEY *key, const char *propq, bool encrypting,
                  const Options &options) {
    PkeyCtxPtr ctx(EVP_PKEY_CTX_new_from_pkey(libctx(), key, propq));
    if (!ctx || (encrypting ? EVP_PKEY_encrypt_init(ctx.get())
                            : EVP_PKEY_decrypt_init(ctx.get())) <= 0) {
      return nullptr;
    }
    for (const auto &option : options) {
      if (EVP_PKEY_CTX_ctrl_str(ctx.get(), option.first.c_str(),
                                option.second.c_str()) <= 0) {
        return nullptr;
      }
    }
    return ctx;
  }

  // One encryption or decryption of |in| over |ctx|, or empty when it fails.
  static Bytes Run(EVP_PKEY_CTX *ctx, bool encrypting, const Bytes &in) {
    Bytes out(kModulusLen);
    size_t len = out.size();
    if (ctx == nullptr ||
        (encrypting
             ? EVP_PKEY_encrypt(ctx, out.data(), &len, in.data(), in.size())
             : EVP_PKEY_decrypt(ctx, out.data(), &len, in.data(), in.size())) <=
            0) {
      return {};
    }
    out.resize(len);
    return out;
  }

  // |encoded| as a ciphertext whose padding a decryption then checks.
  Bytes EncryptRaw(EVP_PKEY *key, const Bytes &encoded) {
    return Run(Init(key, kRequireDefault, true, kRaw).get(), true, encoded);
  }

  // A context to decrypt a TLS premaster secret offered at |client_version|. A
  // zero version is not set.
  PkeyCtxPtr InitTls(EVP_PKEY *key, const char *propq,
                     unsigned int client_version,
                     unsigned int negotiated_version = 0) {
    PkeyCtxPtr ctx = Init(key, propq, false, {});
    std::vector<OSSL_PARAM> params;
    if (client_version != 0) {
      params.push_back(OSSL_PARAM_construct_uint(
          OSSL_ASYM_CIPHER_PARAM_TLS_CLIENT_VERSION, &client_version));
    }
    if (negotiated_version != 0) {
      params.push_back(OSSL_PARAM_construct_uint(
          OSSL_ASYM_CIPHER_PARAM_TLS_NEGOTIATED_VERSION, &negotiated_version));
    }
    params.push_back(OSSL_PARAM_construct_end());
    if (!ctx ||
        EVP_PKEY_CTX_set_rsa_padding(ctx.get(), RSA_PKCS1_WITH_TLS_PADDING) <=
            0 ||
        !EVP_PKEY_CTX_set_params(ctx.get(), params.data())) {
      return nullptr;
    }
    return ctx;
  }
};

TEST_F(RsaAsymCipherTest, InteroperatesWithDefault) {
  PkeyPtr key = Decode();
  ASSERT_TRUE(key);
  const Options oaep_sha384 = {{"rsa_padding_mode", "oaep"},
                               {"rsa_oaep_md", "SHA2-384"}};
  const Bytes message = {'s', 'e', 'c', 'r', 'e', 't'};
  const NamedOptions kCases[] = {
      {"PKCS#1 v1.5", kPkcs1},
      {"raw", kRaw},
      {"OAEP, default digests", kOaep},
      {"OAEP, MGF1 follows the digest", oaep_sha384},
      {"OAEP, every parameter", kOaepParams},
  };

  for (const NamedOptions &c : kCases) {
    SCOPED_TRACE(c.name);
    const Bytes in = &c.options == &kRaw ? Block({0}, 0x5a, message) : message;
    for (const auto &peers : {std::make_pair(kRequireAwslc, kRequireDefault),
                              std::make_pair(kRequireDefault, kRequireAwslc)}) {
      SCOPED_TRACE(peers.first);
      PkeyCtxPtr encrypt = Init(key.get(), peers.first, true, c.options);
      PkeyCtxPtr decrypt = Init(key.get(), peers.second, false, c.options);
      ASSERT_TRUE(encrypt);
      ASSERT_TRUE(decrypt);
      EXPECT_NE(ProviderOf(encrypt.get()), ProviderOf(decrypt.get()));

      const Bytes ciphertext = Run(encrypt.get(), true, in);
      ASSERT_EQ(kModulusLen, ciphertext.size());
      EXPECT_EQ(in, Run(decrypt.get(), false, ciphertext));
    }
  }
  EXPECT_EQ(0ul, ERR_peek_error());
}

TEST_F(RsaAsymCipherTest, ReportsParametersLikeDefault) {
  PkeyPtr key = Decode();
  ASSERT_TRUE(key);

  struct Report {
    int padding = 0;
    std::string padding_name;
    std::string oaep_digest;
    std::string mgf1_digest;
    Bytes label;
    unsigned int client_version = 0;
    unsigned int negotiated_version = 0;
  };
  auto report = [&](const char *propq, const Options &options, Report *out) {
    PkeyCtxPtr ctx = Init(key.get(), propq, false, options);
    unsigned int client_version = TLS1_2_VERSION;
    unsigned int negotiated_version = TLS1_1_VERSION;
    OSSL_PARAM versions[] = {
        OSSL_PARAM_construct_uint(OSSL_ASYM_CIPHER_PARAM_TLS_CLIENT_VERSION,
                                  &client_version),
        OSSL_PARAM_construct_uint(OSSL_ASYM_CIPHER_PARAM_TLS_NEGOTIATED_VERSION,
                                  &negotiated_version),
        OSSL_PARAM_construct_end()};
    char padding_name[16] = {0};
    char oaep_digest[32] = {0};
    char mgf1_digest[32] = {0};
    void *label = nullptr;
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_int(OSSL_ASYM_CIPHER_PARAM_PAD_MODE,
                                 &out->padding),
        OSSL_PARAM_construct_utf8_string(OSSL_ASYM_CIPHER_PARAM_OAEP_DIGEST,
                                         oaep_digest, sizeof(oaep_digest)),
        OSSL_PARAM_construct_utf8_string(OSSL_ASYM_CIPHER_PARAM_MGF1_DIGEST,
                                         mgf1_digest, sizeof(mgf1_digest)),
        OSSL_PARAM_construct_octet_ptr(OSSL_ASYM_CIPHER_PARAM_OAEP_LABEL,
                                       &label, 0),
        OSSL_PARAM_construct_uint(OSSL_ASYM_CIPHER_PARAM_TLS_CLIENT_VERSION,
                                  &out->client_version),
        OSSL_PARAM_construct_uint(OSSL_ASYM_CIPHER_PARAM_TLS_NEGOTIATED_VERSION,
                                  &out->negotiated_version),
        OSSL_PARAM_construct_end()};
    OSSL_PARAM name[] = {
        OSSL_PARAM_construct_utf8_string(OSSL_ASYM_CIPHER_PARAM_PAD_MODE,
                                         padding_name, sizeof(padding_name)),
        OSSL_PARAM_construct_end()};
    if (!ctx || !EVP_PKEY_CTX_set_params(ctx.get(), versions) ||
        !EVP_PKEY_CTX_get_params(ctx.get(), params) ||
        !EVP_PKEY_CTX_get_params(ctx.get(), name)) {
      return false;
    }
    const unsigned char *bytes = static_cast<const unsigned char *>(label);
    out->padding_name = padding_name;
    out->oaep_digest = oaep_digest;
    out->mgf1_digest = mgf1_digest;
    out->label.assign(bytes, bytes + params[3].return_size);
    return true;
  };

  const Options kNone;
  const NamedOptions kCases[] = {
      {"as initialized", kNone},
      {"raw", kRaw},
      {"OAEP, default digests", kOaep},
      {"OAEP, every parameter", kOaepParams},
  };
  for (const NamedOptions &c : kCases) {
    SCOPED_TRACE(c.name);
    Report ours;
    Report theirs;
    ASSERT_TRUE(report(kRequireAwslc, c.options, &ours));
    ASSERT_TRUE(report(kRequireDefault, c.options, &theirs));
    EXPECT_EQ(theirs.padding, ours.padding);
    EXPECT_EQ(theirs.padding_name, ours.padding_name);
    EXPECT_EQ(theirs.oaep_digest, ours.oaep_digest);
    EXPECT_EQ(theirs.mgf1_digest, ours.mgf1_digest);
    EXPECT_EQ(theirs.label, ours.label);
    EXPECT_EQ(theirs.client_version, ours.client_version);
    EXPECT_EQ(theirs.negotiated_version, ours.negotiated_version);
  }
  EXPECT_EQ(0ul, ERR_peek_error());
}

TEST_F(RsaAsymCipherTest, DeclaresParams) {
  PkeyPtr key = Decode();
  ASSERT_TRUE(key);
  PkeyCtxPtr ctx = Init(key.get(), kRequireAwslc, false, {});
  ASSERT_TRUE(ctx);

  // Without OSSL_ASYM_CIPHER_PARAM_IMPLICIT_REJECTION, whose presence tells a
  // caller that bad PKCS#1 v1.5 padding is not reported.
  EXPECT_EQ(
      (std::set<std::string>{OSSL_ASYM_CIPHER_PARAM_PAD_MODE,
                             OSSL_ASYM_CIPHER_PARAM_OAEP_DIGEST,
                             OSSL_ASYM_CIPHER_PARAM_OAEP_DIGEST_PROPS,
                             OSSL_ASYM_CIPHER_PARAM_MGF1_DIGEST,
                             OSSL_ASYM_CIPHER_PARAM_MGF1_DIGEST_PROPS,
                             OSSL_ASYM_CIPHER_PARAM_OAEP_LABEL,
                             OSSL_ASYM_CIPHER_PARAM_TLS_CLIENT_VERSION,
                             OSSL_ASYM_CIPHER_PARAM_TLS_NEGOTIATED_VERSION}),
      Names(EVP_PKEY_CTX_settable_params(ctx.get())));
  EXPECT_EQ(
      (std::set<std::string>{
          OSSL_ASYM_CIPHER_PARAM_PAD_MODE, OSSL_ASYM_CIPHER_PARAM_OAEP_DIGEST,
          OSSL_ASYM_CIPHER_PARAM_MGF1_DIGEST, OSSL_ASYM_CIPHER_PARAM_OAEP_LABEL,
          OSSL_ASYM_CIPHER_PARAM_TLS_CLIENT_VERSION,
          OSSL_ASYM_CIPHER_PARAM_TLS_NEGOTIATED_VERSION,
          OSSL_ASYM_CIPHER_PARAM_IMPLICIT_REJECTION,
          OSSL_ASYM_CIPHER_PARAM_FIPS_APPROVED_INDICATOR}),
      Names(EVP_PKEY_CTX_gettable_params(ctx.get())));
}

// CMS and PKCS#7 turn implicit rejection off, which is all AWS-LC offers. A
// caller that turns it on must not be told that it worked.
TEST_F(RsaAsymCipherTest, RefusesToTurnOnImplicitRejection) {
  PkeyPtr key = Decode();
  ASSERT_TRUE(key);
  PkeyCtxPtr ctx = Init(key.get(), kRequireAwslc, false, {});
  ASSERT_TRUE(ctx);
  unsigned int value = 0;
  OSSL_PARAM params[] = {OSSL_PARAM_construct_uint(
                             OSSL_ASYM_CIPHER_PARAM_IMPLICIT_REJECTION, &value),
                         OSSL_PARAM_construct_end()};

  EXPECT_TRUE(EVP_PKEY_CTX_set_params(ctx.get(), params));
  EXPECT_EQ(0ul, ERR_peek_error());

  value = 1;
  EXPECT_FALSE(EVP_PKEY_CTX_set_params(ctx.get(), params));
  const std::vector<ErrorRecord> refused = ProviderErrors(DrainErrors());
  ASSERT_EQ(1u, refused.size());
  EXPECT_EQ((unsigned long)AWSLC_PROV_R_INVALID_PARAMETER, refused[0].reason());
  EXPECT_EQ(OSSL_ASYM_CIPHER_PARAM_IMPLICIT_REJECTION, refused[0].data);

  ASSERT_TRUE(EVP_PKEY_CTX_get_params(ctx.get(), params));
  EXPECT_EQ(0u, value);
}

// The label is a string of known length. A NULL one must not be read, and a
// pointer to one is refused rather than followed.
TEST_F(RsaAsymCipherTest, RefusesLabelWithoutData) {
  PkeyPtr key = Decode();
  ASSERT_TRUE(key);
  PkeyCtxPtr ctx = Init(key.get(), kRequireAwslc, true, {});
  ASSERT_TRUE(ctx);

  for (const OSSL_PARAM &label :
       {OSSL_PARAM_construct_octet_string(OSSL_ASYM_CIPHER_PARAM_OAEP_LABEL,
                                          nullptr, 5),
        OSSL_PARAM_construct_octet_ptr(OSSL_ASYM_CIPHER_PARAM_OAEP_LABEL,
                                       nullptr, 5)}) {
    const OSSL_PARAM params[] = {label, OSSL_PARAM_construct_end()};
    EXPECT_FALSE(EVP_PKEY_CTX_set_params(ctx.get(), params));
    const std::vector<ErrorRecord> refused = ProviderErrors(DrainErrors());
    ASSERT_EQ(1u, refused.size());
    EXPECT_EQ(OSSL_ASYM_CIPHER_PARAM_OAEP_LABEL, refused[0].data);
  }
}

// Every defect gives a fresh random premaster secret in place of the real one,
// and is otherwise a success.
TEST_F(RsaAsymCipherTest, HidesDefectsInTlsPremaster) {
  PkeyPtr key = Decode();
  ASSERT_TRUE(key);
  // 0x00 0x02, a padding string of 205 bytes, 0x00, then the premaster secret,
  // which the client's version leads.
  const size_t kSeparator = kModulusLen - kPremasterLen - 1;
  Bytes tail(1 + kPremasterLen, 0x5a);
  tail[0] = 0;
  tail[1] = 0x03;
  tail[2] = 0x03;
  const Bytes valid = Block({0x00, 0x02}, 0xff, tail);

  const struct {
    const char *name;
    size_t offset;
    unsigned char value;
    unsigned int negotiated_version;
    bool accepted;
  } kCases[] = {
      {"valid", 0, 0x00, 0, true},
      {"first byte", 0, 0x01, 0, false},
      {"block type", 1, 0x01, 0, false},
      {"padding string starts with zero", 2, 0x00, 0, false},
      {"padding string ends with zero", kSeparator - 1, 0x00, 0, false},
      {"no separator", kSeparator, 0x01, 0, false},
      {"major version", kSeparator + 1, 0x02, 0, false},
      {"minor version", kSeparator + 2, 0x02, 0, false},
      {"negotiated version", kSeparator + 2, 0x02, TLS1_1_VERSION, true},
  };
  for (const auto &c : kCases) {
    SCOPED_TRACE(c.name);
    Bytes encoded = valid;
    encoded[c.offset] = c.value;
    const Bytes ciphertext = EncryptRaw(key.get(), encoded);
    ASSERT_FALSE(ciphertext.empty());
    const Bytes premaster(encoded.end() - kPremasterLen, encoded.end());

    for (const char *propq : {kRequireAwslc, kRequireDefault}) {
      SCOPED_TRACE(propq);
      PkeyCtxPtr ctx =
          InitTls(key.get(), propq, TLS1_2_VERSION, c.negotiated_version);
      ASSERT_TRUE(ctx);
      const Bytes first = Run(ctx.get(), false, ciphertext);
      const Bytes second = Run(ctx.get(), false, ciphertext);
      EXPECT_EQ(kPremasterLen, first.size());
      EXPECT_EQ(kPremasterLen, second.size());
      EXPECT_EQ(c.accepted, first == premaster);
      EXPECT_EQ(c.accepted, first == second);
      EXPECT_EQ(0ul, ERR_peek_error());
    }
  }
}

// Without the client's version there is nothing to check the premaster secret
// against.
TEST_F(RsaAsymCipherTest, TlsPremasterNeedsClientVersion) {
  PkeyPtr key = Decode();
  ASSERT_TRUE(key);
  PkeyCtxPtr ctx = InitTls(key.get(), kRequireAwslc, 0);
  ASSERT_TRUE(ctx);

  EXPECT_TRUE(Run(ctx.get(), false, Bytes(kModulusLen, 0x5a)).empty());
  const std::vector<ErrorRecord> refused = ProviderErrors(DrainErrors());
  ASSERT_EQ(1u, refused.size());
  EXPECT_EQ((unsigned long)AWSLC_PROV_R_INVALID_PARAMETER, refused[0].reason());
  EXPECT_EQ(OSSL_ASYM_CIPHER_PARAM_TLS_CLIENT_VERSION, refused[0].data);
}

// A padding failure is AWS-LC's, and the provider adds nothing that tells one
// defect from another.
TEST_F(RsaAsymCipherTest, PaddingFailuresLookAlike) {
  PkeyPtr key = Decode();
  ASSERT_TRUE(key);
  const Bytes unlabeled =
      Run(Init(key.get(), kRequireDefault, true, kOaep).get(), true, {0x5a});

  const struct {
    const char *name;
    const Options &options;
    const char *reason;
    std::vector<Bytes> ciphertexts;
  } kCases[] = {
      {"PKCS#1 v1.5: block type, no separator",
       kPkcs1,
       "PADDING_CHECK_FAILED",
       {EncryptRaw(key.get(), Block({0x00, 0x01}, 0xff, {0x00, 0x5a})),
        EncryptRaw(key.get(), Block({0x00, 0x02}, 0xff, {}))}},
      {"OAEP: first byte, label",
       kOaepParams,
       "OAEP_DECODING_ERROR",
       {EncryptRaw(key.get(), Block({0x01}, 0x5a, {})), unlabeled}},
  };
  for (const auto &c : kCases) {
    SCOPED_TRACE(c.name);
    PkeyCtxPtr ctx = Init(key.get(), kRequireAwslc, false, c.options);
    ASSERT_TRUE(ctx);
    std::vector<std::vector<unsigned long>> queues;
    for (const Bytes &ciphertext : c.ciphertexts) {
      ASSERT_EQ(kModulusLen, ciphertext.size());
      Bytes out(kModulusLen, kCanary);
      size_t len = out.size();
      EXPECT_EQ(0, EVP_PKEY_decrypt(ctx.get(), out.data(), &len,
                                    ciphertext.data(), ciphertext.size()));
      EXPECT_EQ(Bytes(kModulusLen, 0), out);
      EXPECT_EQ(kModulusLen, len);

      const std::vector<ErrorRecord> all = DrainErrors();
      ASSERT_FALSE(all.empty());
      EXPECT_EQ(all.size(), ProviderErrors(all).size())
          << "a record escaped the private library";
      EXPECT_NE(std::string::npos, all.back().data.find(c.reason))
          << all.back().data;
      std::vector<unsigned long> queue;
      for (const ErrorRecord &record : all) {
        queue.push_back(record.code);
      }
      queues.push_back(queue);
    }
    EXPECT_EQ(queues[0], queues[1]);
  }
}

TEST_F(RsaAsymCipherTest, BoundsOutput) {
  PkeyPtr key = Decode();
  ASSERT_TRUE(key);
  const Bytes in(kModulusLen, 0x5a);
  PkeyCtxPtr encrypt = Init(key.get(), kRequireAwslc, true, kRaw);
  PkeyCtxPtr decrypt = Init(key.get(), kRequireAwslc, false, kRaw);
  PkeyCtxPtr tls = InitTls(key.get(), kRequireAwslc, TLS1_2_VERSION);

  const struct {
    const char *name;
    EVP_PKEY_CTX *ctx;
    int (*run)(EVP_PKEY_CTX *, unsigned char *, size_t *, const unsigned char *,
               size_t);
    size_t size;
  } kCases[] = {
      {"encrypt", encrypt.get(), EVP_PKEY_encrypt, kModulusLen},
      {"decrypt", decrypt.get(), EVP_PKEY_decrypt, kModulusLen},
      {"TLS premaster", tls.get(), EVP_PKEY_decrypt, kPremasterLen},
  };
  for (const auto &c : kCases) {
    SCOPED_TRACE(c.name);
    ASSERT_NE(nullptr, c.ctx);
    size_t len = 0;
    EXPECT_EQ(1, c.run(c.ctx, nullptr, &len, in.data(), in.size()));
    EXPECT_EQ(c.size, len);
    EXPECT_EQ(0ul, ERR_peek_error());

    Bytes out(c.size, kCanary);
    len = c.size - 1;
    EXPECT_EQ(0, c.run(c.ctx, out.data(), &len, in.data(), in.size()));
    EXPECT_EQ(kCanary, out.back());
    EXPECT_FALSE(ProviderErrors(DrainErrors()).empty());
  }
}

TEST_F(RsaAsymCipherTest, DuplicateOutlivesOriginal) {
  PkeyPtr key = Decode();
  ASSERT_TRUE(key);
  const Bytes message = {0x5a};
  const Bytes ciphertext = Run(
      Init(key.get(), kRequireDefault, true, kOaepParams).get(), true, message);
  ASSERT_FALSE(ciphertext.empty());

  PkeyCtxPtr ctx = Init(key.get(), kRequireAwslc, false, kOaepParams);
  ASSERT_TRUE(ctx);
  PkeyCtxPtr copy(EVP_PKEY_CTX_dup(ctx.get()));
  ASSERT_TRUE(copy);
  ctx.reset();
  EXPECT_EQ(message, Run(copy.get(), false, ciphertext));
}

// RFC 4055 limits an RSA-PSS key to signing. The refusal is AWS-LC's.
TEST_F(RsaAsymCipherTest, AwslcRefusesRsaPssKeys) {
  PkeyPtr rsa = Decode();
  ASSERT_TRUE(rsa);
  PkeyPtr key = CopyIntoType(rsa.get(), "RSA-PSS", kRequireAwslc);
  ASSERT_TRUE(key);

  for (bool encrypting : {true, false}) {
    SCOPED_TRACE(encrypting);
    EXPECT_FALSE(Init(key.get(), kRequireAwslc, encrypting, {}));
    const std::vector<ErrorRecord> refused = ProviderErrors(DrainErrors());
    ASSERT_EQ(1u, refused.size());
    EXPECT_NE(std::string::npos,
              refused[0].data.find("OPERATION_NOT_SUPPORTED_FOR_THIS_KEYTYPE"))
        << refused[0].data;
  }
}

// AWS-LC's indicator moves for the digests OAEP uses, which must not be taken
// as approval of the encryption. A fetch for fips=yes does not find it, and
// every operation, but no size probe, is reported unapproved.
TEST_F(RsaAsymCipherTest, ReportsUnapproved) {
  PkeyPtr key = Decode();
  ASSERT_TRUE(key);
  EXPECT_EQ(nullptr,
            EVP_ASYM_CIPHER_fetch(libctx(), "RSA", "provider=awslc,fips=yes"));
  UnapprovedCallCounter unapproved(libctx());

  PkeyCtxPtr encrypt = Init(key.get(), kRequireAwslc, true, kOaep);
  ASSERT_TRUE(encrypt);
  size_t len = 0;
  ASSERT_EQ(1, EVP_PKEY_encrypt(encrypt.get(), nullptr, &len, nullptr, 0));
  EXPECT_EQ(0, unapproved.count());
  const Bytes ciphertext = Run(encrypt.get(), true, {0x5a});
  ASSERT_FALSE(ciphertext.empty());
  EXPECT_EQ(0, FipsIndicator(encrypt.get()));
  EXPECT_EQ(kFipsBuild, unapproved.count());

  PkeyCtxPtr decrypt = Init(key.get(), kRequireAwslc, false, kOaep);
  ASSERT_TRUE(decrypt);
  ASSERT_FALSE(Run(decrypt.get(), false, ciphertext).empty());
  EXPECT_EQ(0, FipsIndicator(decrypt.get()));
  EXPECT_EQ(2 * kFipsBuild, unapproved.count());
}

// An application that vetoes the unapproved decryption gets no plaintext.
TEST_F(RsaAsymCipherTest, VetoWithholdsPlaintext) {
  if (!kFipsBuild) {
    GTEST_SKIP() << "only a FIPS provider asks";
  }
  PkeyPtr key = Decode();
  ASSERT_TRUE(key);
  const Bytes ciphertext =
      Run(Init(key.get(), kRequireDefault, true, kPkcs1).get(), true,
          Bytes(16, 0x5a));
  ASSERT_FALSE(ciphertext.empty());
  PkeyCtxPtr ctx = Init(key.get(), kRequireAwslc, false, kPkcs1);
  ASSERT_TRUE(ctx);

  Bytes out(kModulusLen, kCanary);
  size_t len = out.size();
  OSSL_INDICATOR_set_callback(libctx(), [](const char *, const char *,
                                           const OSSL_PARAM[]) { return 0; });
  const int ret = EVP_PKEY_decrypt(ctx.get(), out.data(), &len,
                                   ciphertext.data(), ciphertext.size());
  OSSL_INDICATOR_set_callback(libctx(), nullptr);
  EXPECT_EQ(0, ret);
  EXPECT_EQ(Bytes(kModulusLen, 0), out);
}

}  // namespace
}  // namespace awslc_provider_test
