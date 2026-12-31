// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

// The provider-global surface: that the module loads, reports itself correctly,
// and declines unsupported operation classes so fetches fall through to another
// provider rather than failing.

#include "test/test_fixture.h"

#include <dlfcn.h>

#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <openssl/provider.h>

#include <map>
#include <string>
#include <utility>
#include <vector>

#include "boundary.h"

namespace awslc_provider_test {
namespace {

#ifndef AWSLC_PROVIDER_CONFIG_FILE
#error "AWSLC_PROVIDER_CONFIG_FILE must be defined by the build"
#endif

TEST_F(ProviderTest, Loads) {
  EXPECT_TRUE(OSSL_PROVIDER_available(libctx(), kProviderName));
  EXPECT_STREQ(kProviderName, OSSL_PROVIDER_get0_name(awslc()));
}

TEST_F(DefaultLibCtxTest, Loads) {
  EXPECT_TRUE(OSSL_PROVIDER_available(nullptr, kProviderName));
  EXPECT_STREQ(kProviderName, OSSL_PROVIDER_get0_name(awslc()));
}

TEST_F(ProviderTest, ReportsSelfDescribingParams) {
  const char *name = nullptr;
  const char *version = nullptr;
  const char *buildinfo = nullptr;
  int status = 0;

  OSSL_PARAM params[] = {
      OSSL_PARAM_construct_utf8_ptr(OSSL_PROV_PARAM_NAME,
                                    const_cast<char **>(&name), 0),
      OSSL_PARAM_construct_utf8_ptr(OSSL_PROV_PARAM_VERSION,
                                    const_cast<char **>(&version), 0),
      OSSL_PARAM_construct_utf8_ptr(OSSL_PROV_PARAM_BUILDINFO,
                                    const_cast<char **>(&buildinfo), 0),
      OSSL_PARAM_construct_int(OSSL_PROV_PARAM_STATUS, &status),
      OSSL_PARAM_construct_end()};

  ASSERT_TRUE(OSSL_PROVIDER_get_params(awslc(), params));

  ASSERT_NE(nullptr, name);
  EXPECT_STREQ("AWS-LC Provider", name);
  ASSERT_NE(nullptr, version);

  // buildinfo is where the AWS-LC identity belongs. A consumer cannot otherwise
  // tell which AWS-LC is underneath, since our own version deliberately does not
  // say.
  ASSERT_NE(nullptr, buildinfo);
  EXPECT_NE(std::string::npos, std::string(buildinfo).find("AWS-LC"));
#if defined(AWSLC_FIPS)
  EXPECT_NE(std::string::npos, std::string(buildinfo).find("AWS-LC FIPS"));
#else
  EXPECT_EQ(std::string::npos, std::string(buildinfo).find("AWS-LC FIPS"));
#endif

  EXPECT_EQ(1, status);
}

TEST_F(ProviderTest, RaisesErrorsUnderItsOwnErrorLibrary) {
  int wrong_type = 0;
  OSSL_PARAM params[] = {
      OSSL_PARAM_construct_int(OSSL_PROV_PARAM_NAME, &wrong_type),
      OSSL_PARAM_construct_end()};

  ASSERT_FALSE(OSSL_PROVIDER_get_params(awslc(), params))
      << "provider accepted OSSL_PROV_PARAM_NAME as an integer";

  const std::vector<ErrorRecord> ours = ProviderErrors(DrainErrors());
  ASSERT_EQ(1u, ours.size()) << "a failed get_params raised " << ours.size()
                             << " errors under " << kProviderName;

  EXPECT_EQ((unsigned long)AWSLC_PROV_R_INVALID_PARAMETER, ours[0].reason());
  ASSERT_NE(nullptr, ours[0].reason_text());
  EXPECT_STREQ("invalid parameter", ours[0].reason_text());
  EXPECT_NE(std::string::npos, ours[0].file.find("frontend/utils.c"))
      << ours[0].file;
  EXPECT_GT(ours[0].line, 0);
  EXPECT_EQ(OSSL_PROV_PARAM_NAME, ours[0].data);
}

// Applications pass ERR_reason_error_string's result to "%s" without checking
// it for NULL.
TEST_F(ProviderTest, NamesAwslcReasons) {
  const unsigned char salt[1] = {0};
  unsigned char out[32];
  EXPECT_FALSE(EVP_PBE_scrypt_ex("pass", 4, salt, sizeof(salt), /*N=*/1024,
                                 /*r=*/8, /*p=*/1, /*maxmem=*/1024, out,
                                 sizeof(out), libctx(), kRequireAwslc));
  std::vector<ErrorRecord> ours = ProviderErrors(DrainErrors());
  ASSERT_EQ(1u, ours.size());
  EXPECT_STREQ("MEMORY_LIMIT_EXCEEDED", ours[0].reason_text());

  // AWS-LC reports a cancelled key generation with a cross-library reason.
  PkeyCtxPtr ctx(EVP_PKEY_CTX_new_from_name(libctx(), "RSA", kRequireAwslc));
  ASSERT_TRUE(ctx);
  ASSERT_EQ(1, EVP_PKEY_keygen_init(ctx.get()));
  EVP_PKEY_CTX_set_cb(ctx.get(), [](EVP_PKEY_CTX *) { return 0; });
  EVP_PKEY *key = nullptr;
  EXPECT_LE(EVP_PKEY_generate(ctx.get(), &key), 0);
  ours = ProviderErrors(DrainErrors());
  ASSERT_EQ(1u, ours.size());
  EXPECT_STREQ("bignum routines", ours[0].reason_text());
}

// An application can use AWS-LC directly in the same thread and leave errors on
// the queue the provider reads.
TEST_F(ProviderTest, DoesNotReportErrorsAlreadyOnAwslcsQueue) {
  void *crypto = dlopen(AWSLC_CRYPTO_LIBRARY_FILE, RTLD_NOW | RTLD_NOLOAD);
  ASSERT_NE(nullptr, crypto) << dlerror();
  const auto put_error =
      reinterpret_cast<void (*)(int, int, int, const char *, unsigned)>(
          dlsym(crypto, "ERR_put_error"));
  ASSERT_NE(nullptr, put_error);
  put_error(/*library=*/4, /*unused=*/0, /*reason=*/100, "stale.c", 1);

  // AWS-LC refuses the size.
  PkeyPtr key(EVP_PKEY_Q_keygen(libctx(), kRequireAwslc, "RSA", size_t{1024}));
  EXPECT_FALSE(key);
  const std::vector<ErrorRecord> ours = ProviderErrors(DrainErrors());
  EXPECT_EQ(1u, ours.size());
  for (const ErrorRecord &record : ours) {
    EXPECT_NE("stale.c", record.file);
  }
  dlclose(crypto);
}

TEST_F(ProviderTest, DeclaresGettableParams) {
  const OSSL_PARAM *gettable = OSSL_PROVIDER_gettable_params(awslc());
  ASSERT_NE(nullptr, gettable);

  for (const char *key : {OSSL_PROV_PARAM_NAME, OSSL_PROV_PARAM_VERSION,
                          OSSL_PROV_PARAM_BUILDINFO, OSSL_PROV_PARAM_STATUS}) {
    EXPECT_NE(nullptr, OSSL_PARAM_locate_const(gettable, key))
        << "get_params answers " << key << " but does not advertise it";
  }
}

TEST_F(ProviderTest, RunsBackendSelfTest) {
  EXPECT_TRUE(OSSL_PROVIDER_self_test(awslc()));
}

// An operation class the provider does not serve must return NULL from
// query_operation, which is what lets the fetch fall through to another provider
// instead of failing.
//
// Camellia rather than an algorithm we might serve later: AWS-LC is built
// OPENSSL_NO_CAMELLIA and OpenSSL's default provider does serve it
#define AWSLC_TEST_UNBACKED_CIPHER "CAMELLIA-256-CBC"

TEST_F(ProviderTest, DoesNotClaimUnimplementedOperations) {
  EVP_CIPHER *cipher =
      EVP_CIPHER_fetch(libctx(), AWSLC_TEST_UNBACKED_CIPHER, kRequireAwslc);
  EXPECT_EQ(nullptr, cipher)
      << "provider claimed " AWSLC_TEST_UNBACKED_CIPHER
         ", which AWS-LC does not implement";
  EVP_CIPHER_free(cipher);
}

// The other half of the same contract, and the more important half: an algorithm
// we decline must still resolve, served by default. This is what makes
// '?provider=awslc' safe to set system-wide.
TEST_F(ProviderTest, UnimplementedOperationsFallThroughToDefault) {
  EVP_CIPHER *cipher =
      EVP_CIPHER_fetch(libctx(), AWSLC_TEST_UNBACKED_CIPHER, kPreferAwslc);
  ASSERT_NE(nullptr, cipher) << "a declined cipher did not fall through";
  EXPECT_STREQ("default",
               OSSL_PROVIDER_get0_name(EVP_CIPHER_get0_provider(cipher)));
  EVP_CIPHER_free(cipher);
}

// fips=yes is published only when the linked AWS-LC is in FIPS mode.
TEST_F(ProviderTest, PublishesFipsPropertyOnlyInFipsMode) {
  MdPtr md(EVP_MD_fetch(libctx(), "SHA2-256", "provider=awslc,fips=yes"));
#if defined(AWSLC_FIPS)
  ASSERT_TRUE(md);
  EXPECT_STREQ(kProviderName,
               OSSL_PROVIDER_get0_name(EVP_MD_get0_provider(md.get())));
#else
  EXPECT_FALSE(md) << "fips=yes was published by a non-FIPS AWS-LC";
#endif
}

// One entry of a provider capability: the OSSL_PARAM type of each param and its
// value as text.
using CapabilityEntry =
    std::map<std::string, std::pair<unsigned int, std::string>>;

// Appends every entry |provider| reports for |capability| to |entries|, and
// returns what the provider returned.
int GetCapability(const OSSL_PROVIDER *provider, const char *capability,
                  std::vector<CapabilityEntry> *entries) {
  return OSSL_PROVIDER_get_capabilities(
      provider, capability,
      [](const OSSL_PARAM params[], void *arg) {
        CapabilityEntry entry;
        for (const OSSL_PARAM *p = params; p->key != nullptr; p++) {
          const char *text = nullptr;
          int64_t number = 0;
          if (!OSSL_PARAM_get_utf8_string_ptr(p, &text) &&
              !OSSL_PARAM_get_int64(p, &number)) {
            return 0;
          }
          entry[p->key] = {p->data_type,
                           text != nullptr ? text : std::to_string(number)};
        }
        static_cast<std::vector<CapabilityEntry> *>(arg)->push_back(entry);
        return 1;
      },
      entries);
}

// libssl drops a TLS-SIGALG entry whose key type is fetched from a different
// provider, so TLS loses every scheme default advertises for keys awslc serves
// unless awslc advertises it the same way.
TEST_F(ProviderTest, AdvertisesTlsSigalgsForItsKeys) {
  ProviderPtr fallback(OSSL_PROVIDER_load(libctx(), "default"));
  ASSERT_TRUE(fallback);
  std::vector<CapabilityEntry> defaults;
  ASSERT_TRUE(GetCapability(fallback.get(), "TLS-SIGALG", &defaults));

  std::vector<CapabilityEntry> expected;
  for (const CapabilityEntry &entry : defaults) {
    const std::string name = entry.at(OSSL_CAPABILITY_TLS_SIGALG_NAME).second;
    EVP_KEYMGMT *keymgmt =
        EVP_KEYMGMT_fetch(libctx(), name.c_str(), kPreferAwslc);
    ASSERT_NE(nullptr, keymgmt) << name;
    if (EVP_KEYMGMT_get0_provider(keymgmt) == awslc()) {
      expected.push_back(entry);
    }
    EVP_KEYMGMT_free(keymgmt);
  }
  ASSERT_FALSE(expected.empty());

  std::vector<CapabilityEntry> ours;
  ASSERT_TRUE(GetCapability(awslc(), "TLS-SIGALG", &ours));
  EXPECT_EQ(expected, ours);
}

// SSL_CTX_new fails if any loaded provider returns 0 for TLS-GROUP.
TEST_F(ProviderTest, SucceedsForCapabilitiesItDoesNotHave) {
  std::vector<CapabilityEntry> groups;
  EXPECT_TRUE(GetCapability(awslc(), "TLS-GROUP", &groups));
  EXPECT_TRUE(groups.empty());
}

// Reproduce the deployed path: the config activates both providers and installs
// the optional awslc property as the libctx's default query. Fetches below pass
// no explicit property string, so both selection outcomes come from the config.
TEST(ProviderConfigTest, LoadsPreferenceAndFallback) {
  LibCtxPtr libctx(OSSL_LIB_CTX_new());
  ASSERT_TRUE(libctx);
  ASSERT_TRUE(OSSL_PROVIDER_set_default_search_path(
      libctx.get(), AWSLC_PROVIDER_MODULE_DIR));
  ASSERT_TRUE(
      OSSL_LIB_CTX_load_config(libctx.get(), AWSLC_PROVIDER_CONFIG_FILE));

  EXPECT_TRUE(OSSL_PROVIDER_available(libctx.get(), kProviderName));
  EXPECT_TRUE(OSSL_PROVIDER_available(libctx.get(), "default"));

  char *properties = EVP_get1_default_properties(libctx.get());
  ASSERT_NE(nullptr, properties);
  EXPECT_STREQ(kPreferAwslc, properties);
  OPENSSL_free(properties);

  MdPtr preferred(EVP_MD_fetch(libctx.get(), "SHA2-256", nullptr));
  ASSERT_TRUE(preferred);
  EXPECT_STREQ(
      kProviderName,
      OSSL_PROVIDER_get0_name(EVP_MD_get0_provider(preferred.get())));

  EVP_CIPHER *fallback =
      EVP_CIPHER_fetch(libctx.get(), AWSLC_TEST_UNBACKED_CIPHER, nullptr);
  ASSERT_NE(nullptr, fallback) << "a declined cipher did not fall through";
  EXPECT_STREQ(
      "default",
      OSSL_PROVIDER_get0_name(EVP_CIPHER_get0_provider(fallback)));
  EVP_CIPHER_free(fallback);
}

}  // namespace
}  // namespace awslc_provider_test
