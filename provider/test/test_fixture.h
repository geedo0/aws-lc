// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

#ifndef AWSLC_PROVIDER_TEST_FIXTURE_H
#define AWSLC_PROVIDER_TEST_FIXTURE_H

// The fixtures every provider test builds on. The provider is loaded from the
// build tree, so the suite runs without an install step.
//
// There are two, because a provider sees a different library context in each and
// only one of them is what a deployed consumer has:
//
//   ProviderTest       one OSSL_LIB_CTX shared by the whole binary, holding the
//                      provider and default.
//   DefaultLibCtxTest  OpenSSL's default library context, which it names with a
//                      NULL pointer. Almost every real consumer is here.

#include <gtest/gtest.h>

#include <openssl/bio.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/decoder.h>
#include <openssl/encoder.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/indicator.h>
#include <openssl/param_build.h>
#include <openssl/params.h>
#include <openssl/provider.h>
#include <openssl/x509.h>

#include <cctype>
#include <cstdint>
#include <memory>
#include <set>
#include <string>
#include <utility>
#include <vector>

namespace awslc_provider_test {

// The directory holding the freshly built provider, supplied by CMake.
#ifndef AWSLC_PROVIDER_MODULE_DIR
#error "AWSLC_PROVIDER_MODULE_DIR must be defined by the build"
#endif

// The name the provider is loaded and attributed under. Fetch queries and
// OSSL_PROVIDER_get0_name results are compared against this.
#define AWSLC_TEST_PROVIDER_NAME "awslc"

// A preference, not a requirement: anything the provider does not implement
// falls through to whichever other provider does. The whole safety story rests
// on the leading '?', so tests that assert fallthrough use exactly this string.
#define AWSLC_TEST_PREFER "?provider=awslc"

// A hard requirement, used only to prove attribution: a fetch that succeeds
// under this string cannot have been served by anyone else.
#define AWSLC_TEST_REQUIRE "provider=awslc"

static const char *const kProviderName = AWSLC_TEST_PROVIDER_NAME;
static const char *const kPreferAwslc = AWSLC_TEST_PREFER;
static const char *const kRequireAwslc = AWSLC_TEST_REQUIRE;

// Pins the other leg of an interop test, so a future awslc implementation
// cannot silently take it over.
static const char *const kRequireDefault = "provider=default";

#if defined(AWSLC_FIPS)
static constexpr int kFipsBuild = 1;
#else
static constexpr int kFipsBuild = 0;
#endif

// AWS-LC's error library ids, for AWSLC_PROV_ERROR_REASON. A frontend test
// cannot include the AWS-LC header that defines them.
static constexpr int kAwslcLibRsa = 4;
static constexpr int kAwslcLibEvp = 6;
static constexpr int kAwslcLibHmac = 28;
static constexpr int kAwslcLibDigest = 29;
static constexpr int kAwslcLibCipher = 30;
static constexpr int kAwslcLibHkdf = 31;

struct LibCtxDeleter {
  void operator()(OSSL_LIB_CTX *ctx) const { OSSL_LIB_CTX_free(ctx); }
};
struct ProviderDeleter {
  void operator()(OSSL_PROVIDER *p) const { OSSL_PROVIDER_unload(p); }
};
struct MdDeleter {
  void operator()(EVP_MD *md) const { EVP_MD_free(md); }
};
struct MdCtxDeleter {
  void operator()(EVP_MD_CTX *ctx) const { EVP_MD_CTX_free(ctx); }
};
struct CipherDeleter {
  void operator()(EVP_CIPHER *cipher) const { EVP_CIPHER_free(cipher); }
};
struct CipherCtxDeleter {
  void operator()(EVP_CIPHER_CTX *ctx) const { EVP_CIPHER_CTX_free(ctx); }
};
struct PkeyDeleter {
  void operator()(EVP_PKEY *pkey) const { EVP_PKEY_free(pkey); }
};
struct PkeyCtxDeleter {
  void operator()(EVP_PKEY_CTX *ctx) const { EVP_PKEY_CTX_free(ctx); }
};
struct ParamsDeleter {
  void operator()(OSSL_PARAM *params) const { OSSL_PARAM_free(params); }
};
struct ParamBldDeleter {
  void operator()(OSSL_PARAM_BLD *bld) const { OSSL_PARAM_BLD_free(bld); }
};
struct BioDeleter {
  void operator()(BIO *bio) const { BIO_free(bio); }
};
struct SignatureDeleter {
  void operator()(EVP_SIGNATURE *sig) const { EVP_SIGNATURE_free(sig); }
};
struct X509Deleter {
  void operator()(X509 *x509) const { X509_free(x509); }
};

using LibCtxPtr = std::unique_ptr<OSSL_LIB_CTX, LibCtxDeleter>;
using ProviderPtr = std::unique_ptr<OSSL_PROVIDER, ProviderDeleter>;
using MdPtr = std::unique_ptr<EVP_MD, MdDeleter>;
using MdCtxPtr = std::unique_ptr<EVP_MD_CTX, MdCtxDeleter>;
using CipherPtr = std::unique_ptr<EVP_CIPHER, CipherDeleter>;
using CipherCtxPtr = std::unique_ptr<EVP_CIPHER_CTX, CipherCtxDeleter>;
using PkeyPtr = std::unique_ptr<EVP_PKEY, PkeyDeleter>;
using PkeyCtxPtr = std::unique_ptr<EVP_PKEY_CTX, PkeyCtxDeleter>;
using ParamsPtr = std::unique_ptr<OSSL_PARAM, ParamsDeleter>;
using ParamBldPtr = std::unique_ptr<OSSL_PARAM_BLD, ParamBldDeleter>;
using BioPtr = std::unique_ptr<BIO, BioDeleter>;
using SignaturePtr = std::unique_ptr<EVP_SIGNATURE, SignatureDeleter>;
using X509Ptr = std::unique_ptr<X509, X509Deleter>;

// |name| with every character a gtest parameter name cannot hold replaced.
inline std::string TestName(std::string name) {
  for (char &c : name) {
    if (!isalnum(static_cast<unsigned char>(c))) {
      c = '_';
    }
  }
  return name;
}

inline std::string ProviderOf(const EVP_CIPHER *cipher) {
  const OSSL_PROVIDER *provider = EVP_CIPHER_get0_provider(cipher);
  return provider == nullptr ? "<none>" : OSSL_PROVIDER_get0_name(provider);
}

inline std::string ProviderOf(const EVP_PKEY *pkey) {
  const OSSL_PROVIDER *provider = EVP_PKEY_get0_provider(pkey);
  return provider == nullptr ? "<none>" : OSSL_PROVIDER_get0_name(provider);
}

inline std::string ProviderOf(const EVP_PKEY_CTX *ctx) {
  const OSSL_PROVIDER *provider = EVP_PKEY_CTX_get0_provider(ctx);
  return provider == nullptr ? "<none>" : OSSL_PROVIDER_get0_name(provider);
}

inline std::set<std::string> Names(const OSSL_PARAM *params) {
  std::set<std::string> names;
  for (const OSSL_PARAM *p = params; p != nullptr && p->key != nullptr; p++) {
    names.insert(p->key);
  }
  return names;
}

// Params OpenSSL added in 3.6. The provider answers them under any version, so
// a comparison with default adds them to what an older default reports.
constexpr char kEncryptThenMac[] = "encrypt-then-mac";
constexpr char kSecurityCategory[] = "security-category";

// |pkey|'s security category, or -1 when it is not answered.
inline int SecurityCategory(const EVP_PKEY *pkey) {
  int category = -1;
  EVP_PKEY_get_int_param(pkey, kSecurityCategory, &category);
  return category;
}

using Bytes = std::vector<unsigned char>;

inline Bytes FromHex(const std::string &hex) {
  Bytes out;
  for (size_t i = 0; i + 1 < hex.size(); i += 2) {
    out.push_back(
        static_cast<unsigned char>(std::stoul(hex.substr(i, 2), nullptr, 16)));
  }
  return out;
}

// Lowercase, to match the expected-value literals it is compared against.
inline std::string ToHex(const uint8_t *bytes, size_t len) {
  static const char kHex[] = "0123456789abcdef";
  std::string out;
  out.reserve(len * 2);
  for (size_t i = 0; i < len; i++) {
    out.push_back(kHex[bytes[i] >> 4]);
    out.push_back(kHex[bytes[i] & 0x0f]);
  }
  return out;
}

inline const unsigned char *DataOrNull(const Bytes &bytes) {
  return bytes.empty() ? nullptr : bytes.data();
}

// Octet-string params, built the way an application would.
inline ParamsPtr OctetParams(
    const std::vector<std::pair<const char *, Bytes>> &octets) {
  ParamBldPtr bld(OSSL_PARAM_BLD_new());
  if (!bld) {
    return nullptr;
  }
  for (const auto &o : octets) {
    if (!OSSL_PARAM_BLD_push_octet_string(bld.get(), o.first, o.second.data(),
                                          o.second.size())) {
      return nullptr;
    }
  }
  return ParamsPtr(OSSL_PARAM_BLD_to_param(bld.get()));
}

// |pkey|'s octet-string param |name| into |out|, or false when it is not
// answered.
inline bool GetOctets(const EVP_PKEY *pkey, const char *name, Bytes *out) {
  size_t len = 0;
  if (!EVP_PKEY_get_octet_string_param(pkey, name, nullptr, 0, &len)) {
    return false;
  }
  out->assign(len, 0);
  return EVP_PKEY_get_octet_string_param(pkey, name, out->data(), out->size(),
                                         &len) &&
         len == out->size();
}

// |pkey|'s octet-string param |name|, or empty when it is not answered.
inline Bytes Octets(const EVP_PKEY *pkey, const char *name) {
  Bytes out;
  return GetOctets(pkey, name, &out) ? out : Bytes{};
}

// The names |pkey| exports for |selection|.
inline std::set<std::string> ExportedNames(const EVP_PKEY *pkey,
                                           int selection) {
  OSSL_PARAM *params = nullptr;
  if (!EVP_PKEY_todata(pkey, selection, &params)) {
    return {"<export failed>"};
  }
  std::set<std::string> names = Names(params);
  OSSL_PARAM_free(params);
  return names;
}

// |pkey|'s key pair as the DER |structure| default's encoder writes.
inline Bytes EncodeWithDefault(EVP_PKEY *pkey, const char *structure) {
  OSSL_ENCODER_CTX *ctx = OSSL_ENCODER_CTX_new_for_pkey(
      pkey, EVP_PKEY_KEYPAIR, "DER", structure, kRequireDefault);
  unsigned char *der = nullptr;
  size_t der_len = 0;
  Bytes out;
  if (ctx != nullptr && OSSL_ENCODER_CTX_get_num_encoders(ctx) > 0 &&
      OSSL_ENCODER_to_data(ctx, &der, &der_len)) {
    out.assign(der, der + der_len);
  }
  OPENSSL_free(der);
  OSSL_ENCODER_CTX_free(ctx);
  return out;
}

// The context's "fips-indicator", or -1 when |get_params| fails.
template <typename Ctx>
int FipsIndicator(Ctx *ctx, int (*get_params)(Ctx *, OSSL_PARAM *)) {
  int approved = -1;
  OSSL_PARAM params[] = {
      OSSL_PARAM_construct_int(OSSL_ALG_PARAM_FIPS_APPROVED_INDICATOR,
                               &approved),
      OSSL_PARAM_construct_end()};
  return get_params(ctx, params) ? approved : -1;
}

inline int FipsIndicator(EVP_MD_CTX *ctx) {
  return FipsIndicator(ctx, EVP_MD_CTX_get_params);
}

inline int FipsIndicator(EVP_MAC_CTX *ctx) {
  return FipsIndicator(ctx, EVP_MAC_CTX_get_params);
}

inline int FipsIndicator(EVP_CIPHER_CTX *ctx) {
  return FipsIndicator(ctx, EVP_CIPHER_CTX_get_params);
}

inline int FipsIndicator(EVP_PKEY_CTX *ctx) {
  return FipsIndicator(ctx, EVP_PKEY_CTX_get_params);
}

// Records calls to the FIPS indicator callback on |libctx| while in scope,
// answering each with |allow|, and removes the callback when it goes out of
// scope, so a failed assertion cannot leave it installed. The callback takes no
// user argument, so the record is one process-wide value: keep a single counter
// alive at a time.
class UnapprovedCallCounter {
 public:
  explicit UnapprovedCallCounter(OSSL_LIB_CTX *libctx, int allow = 1)
      : libctx_(libctx) {
    record() = {allow, {}};
    OSSL_INDICATOR_set_callback(libctx_, Record);
  }
  ~UnapprovedCallCounter() { OSSL_INDICATOR_set_callback(libctx_, nullptr); }
  UnapprovedCallCounter(const UnapprovedCallCounter &) = delete;
  UnapprovedCallCounter &operator=(const UnapprovedCallCounter &) = delete;

  int count() const { return static_cast<int>(record().heard.size()); }
  // Each call as "<type> <description>", oldest first.
  const std::vector<std::string> &heard() const { return record().heard; }

 private:
  struct Calls {
    int allow;
    std::vector<std::string> heard;
  };
  static Calls &record() {
    static Calls calls;
    return calls;
  }
  static int Record(const char *type, const char *description,
                    const OSSL_PARAM[]) {
    record().heard.push_back(std::string(type) + " " + description);
    return record().allow;
  }

  OSSL_LIB_CTX *libctx_;
};

// One drained OpenSSL error record. In the shared fixture because any operation
// with a failure path owes the queue an explanation.
struct ErrorRecord {
  unsigned long code = 0;
  std::string file;
  int line = 0;
  std::string data;

  unsigned long library() const { return ERR_GET_LIB(code); }
  unsigned long reason() const { return ERR_GET_REASON(code); }
  const char *reason_text() const { return ERR_reason_error_string(code); }

  // OpenSSL returns NULL for an unnamed library. Rendered rather than returned raw
  // so that surfaces as a failed comparison instead of a crash in the test.
  std::string library_name() const {
    const char *name = ERR_lib_error_string(code);
    return name == nullptr ? "<unregistered>" : name;
  }
};

// The whole queue, oldest first.
inline std::vector<ErrorRecord> DrainErrors() {
  std::vector<ErrorRecord> records;

  for (;;) {
    const char *file = nullptr;
    const char *data = nullptr;
    int line = 0;
    int flags = 0;
    const unsigned long code =
        ERR_get_error_all(&file, &line, nullptr, &data, &flags);

    if (code == 0) {
      return records;
    }
    ErrorRecord record;
    record.code = code;
    record.file = file == nullptr ? "" : file;
    record.line = line;
    record.data = data == nullptr ? "" : data;
    records.push_back(record);
  }
}

// Only the records the provider filed. OpenSSL raises its own around a dispatch
// call, so position does not identify ours; the private error library does.
inline std::vector<ErrorRecord> ProviderErrors(
    const std::vector<ErrorRecord> &records) {
  std::vector<ErrorRecord> ours;

  for (const ErrorRecord &record : records) {
    if (record.library_name() == AWSLC_TEST_PROVIDER_NAME) {
      ours.push_back(record);
    }
  }
  return ours;
}

// Owned by the environment in test_main.cc, for the life of the binary.
OSSL_LIB_CTX *SharedLibCtx();
OSSL_PROVIDER *SharedAwslc();

// Borrows the shared libctx, where the provider sits alongside the default
// provider, the fallback leg that makes '?provider=awslc' safe. A test that
// changes libctx-wide state, such as an indicator callback, undoes it on exit.
class ProviderTest : public ::testing::Test {
 protected:
  void SetUp() override {
    ASSERT_NE(nullptr, SharedAwslc())
        << "the shared library context was not set up";
    // The queue is per-thread and process-wide, so each test starts from empty.
    ERR_clear_error();
  }

  void TearDown() override { ERR_clear_error(); }

  OSSL_LIB_CTX *libctx() { return SharedLibCtx(); }
  OSSL_PROVIDER *awslc() { return SharedAwslc(); }

  // |params| imported as a new |type| key by the key manager |propq| selects.
  PkeyPtr FromData(const char *type, const char *propq, int selection,
                   const OSSL_PARAM *params) {
    PkeyCtxPtr ctx(EVP_PKEY_CTX_new_from_name(libctx(), type, propq));
    EVP_PKEY *pkey = nullptr;
    if (!ctx || EVP_PKEY_fromdata_init(ctx.get()) <= 0 ||
        EVP_PKEY_fromdata(ctx.get(), &pkey, selection,
                          const_cast<OSSL_PARAM *>(params)) <= 0) {
      return nullptr;
    }
    return PkeyPtr(pkey);
  }

  // |src|'s |selection|, plus any |extra| params, exported and imported as a
  // new |type| key by the key manager |propq| selects.
  PkeyPtr CopyInto(const EVP_PKEY *src, const char *type, const char *propq,
                   int selection = EVP_PKEY_KEYPAIR,
                   const OSSL_PARAM *extra = nullptr) {
    OSSL_PARAM *exported = nullptr;
    if (!EVP_PKEY_todata(src, selection, &exported)) {
      return nullptr;
    }
    ParamsPtr keypair(exported);
    ParamsPtr merged(extra == nullptr ? nullptr
                                      : OSSL_PARAM_merge(keypair.get(), extra));
    if (extra != nullptr && !merged) {
      return nullptr;
    }
    return FromData(type, propq, selection,
                    merged ? merged.get() : keypair.get());
  }

  // A new |type| key from the key manager |propq| selects. |params| may be
  // NULL.
  PkeyPtr Keygen(const char *type, const char *propq, const OSSL_PARAM *params,
                 int *fips_indicator) {
    PkeyCtxPtr ctx(EVP_PKEY_CTX_new_from_name(libctx(), type, propq));
    EVP_PKEY *pkey = nullptr;
    if (!ctx || EVP_PKEY_keygen_init(ctx.get()) <= 0 ||
        (params != nullptr &&
         EVP_PKEY_CTX_set_params(ctx.get(), params) <= 0) ||
        EVP_PKEY_generate(ctx.get(), &pkey) <= 0) {
      return nullptr;
    }
    if (fips_indicator != nullptr) {
      *fips_indicator = FipsIndicator(ctx.get());
    }
    return PkeyPtr(pkey);
  }

  // An awslc |type| key with no key material, as libssl makes for a peer.
  // |group| may be NULL.
  PkeyPtr ParamGen(const char *type, const char *group = nullptr) {
    PkeyCtxPtr ctx(EVP_PKEY_CTX_new_from_name(libctx(), type, kRequireAwslc));
    EVP_PKEY *pkey = nullptr;
    if (!ctx || EVP_PKEY_paramgen_init(ctx.get()) <= 0 ||
        (group != nullptr &&
         EVP_PKEY_CTX_set_group_name(ctx.get(), group) <= 0) ||
        EVP_PKEY_paramgen(ctx.get(), &pkey) <= 0) {
      return nullptr;
    }
    return PkeyPtr(pkey);
  }

  // The |type| key pair default's decoder reads from a DER PrivateKeyInfo.
  PkeyPtr DecodeWithDefault(const char *type, const Bytes &der) {
    EVP_PKEY *pkey = nullptr;
    OSSL_DECODER_CTX *ctx = OSSL_DECODER_CTX_new_for_pkey(
        &pkey, "DER", "PrivateKeyInfo", type, EVP_PKEY_KEYPAIR, libctx(),
        kRequireDefault);
    const unsigned char *data = der.data();
    size_t len = der.size();
    if (ctx == nullptr || !OSSL_DECODER_from_data(ctx, &data, &len)) {
      EVP_PKEY_free(pkey);
      pkey = nullptr;
    }
    OSSL_DECODER_CTX_free(ctx);
    return PkeyPtr(pkey);
  }

  // A key exchange between |key| and |peer|, ready to derive.
  PkeyCtxPtr DeriveCtx(EVP_PKEY *key, EVP_PKEY *peer, const char *propq) {
    PkeyCtxPtr ctx(EVP_PKEY_CTX_new_from_pkey(libctx(), key, propq));
    if (!ctx || EVP_PKEY_derive_init(ctx.get()) <= 0 ||
        EVP_PKEY_derive_set_peer(ctx.get(), peer) <= 0) {
      return nullptr;
    }
    return ctx;
  }

  // The secret the key exchange |propq| selects derives, or empty. |provider|
  // names who derived it.
  Bytes Derive(EVP_PKEY *key, EVP_PKEY *peer, const char *propq,
               std::string *provider = nullptr) {
    PkeyCtxPtr ctx = DeriveCtx(key, peer, propq);
    size_t len = 0;
    if (!ctx || EVP_PKEY_derive(ctx.get(), nullptr, &len) <= 0) {
      return {};
    }
    if (provider != nullptr) {
      *provider = ProviderOf(ctx.get());
    }
    Bytes secret(len);
    if (EVP_PKEY_derive(ctx.get(), secret.data(), &len) <= 0) {
      return {};
    }
    secret.resize(len);
    return secret;
  }
};

// Loads the provider into OpenSSL's default library context. This is process
// global and logic within OpenSSL handles it slightly differently from
// explicitly created library contexts.
class DefaultLibCtxTest : public ::testing::Test {
 protected:
  void SetUp() override {
    ASSERT_TRUE(OSSL_PROVIDER_set_default_search_path(
        nullptr, AWSLC_PROVIDER_MODULE_DIR))
        << "could not point OpenSSL at " << AWSLC_PROVIDER_MODULE_DIR;
    awslc_.reset(OSSL_PROVIDER_try_load(nullptr, kProviderName, 1));
    ASSERT_TRUE(awslc_) << "could not load the provider from "
                        << AWSLC_PROVIDER_MODULE_DIR
                        << " into the default library context;"
                           " OSSL_provider_init may have failed";
  }

  void TearDown() override {
    awslc_.reset();
    EXPECT_TRUE(OSSL_PROVIDER_set_default_search_path(nullptr, nullptr));
  }

  OSSL_PROVIDER *awslc() { return awslc_.get(); }

 private:
  ProviderPtr awslc_;
};

}  // namespace awslc_provider_test

#endif  // AWSLC_PROVIDER_TEST_FIXTURE_H
