// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

// Properties of the digest operation class, and of the generic EVP_MD slots
// that every row without its own slots shares.
//
// The operation-wide ones hold for every digest the provider registers rather
// than for one algorithm, so they live here rather than in a per-algorithm
// file: adding a variant should not add another copy of them. Each is about how
// our slots handle OSSL_PARAM rather than about any transform.

#include "test/test_fixture.h"

#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/params.h>

#include <cctype>
#include <string>
#include <vector>

#include "boundary.h"

namespace awslc_provider_test {
namespace {

std::string TestName(std::string name) {
  for (char &c : name) {
    if (!isalnum(static_cast<unsigned char>(c))) {
      c = '_';
    }
  }
  return name;
}

// Runs on one digest from each slot implementation: SHA-2's own and the generic
// EVP_MD one.
class DigestTest : public ProviderTest,
                   public ::testing::WithParamInterface<const char *> {
 protected:
  MdPtr FetchRequired() {
    return MdPtr(EVP_MD_fetch(libctx(), GetParam(), kRequireAwslc));
  }
};

INSTANTIATE_TEST_SUITE_P(Slots, DigestTest,
                         testing::Values("SHA2-256", "SHA3-256"),
                         [](const testing::TestParamInfo<const char *> &info) {
                           return TestName(info.param);
                         });

// The init slot's trailing array is NOT digest-scoped: OpenSSL threads the
// caller's whole signature parameter set through it, so keys like "pad-mode"
// arrive there from EVP_DigestSignInit_ex. A provider that rejects unrecognized
// keys in this slot breaks correct callers.
//
// Without this test the failure is invisible from the digest suite: it surfaces
// only when someone signs with parameters, and then it looks like a signature bug.
TEST_P(DigestTest, InitIgnoresForeignParams) {
  MdPtr md = FetchRequired();
  ASSERT_TRUE(md);

  MdCtxPtr ctx(EVP_MD_CTX_new());
  ASSERT_TRUE(ctx);

  int saltlen = 20;
  OSSL_PARAM params[] = {
      OSSL_PARAM_construct_utf8_string(OSSL_SIGNATURE_PARAM_PAD_MODE,
                                       const_cast<char *>("pss"), 0),
      OSSL_PARAM_construct_int(OSSL_SIGNATURE_PARAM_PSS_SALTLEN, &saltlen),
      OSSL_PARAM_construct_end()};

  EXPECT_TRUE(EVP_DigestInit_ex2(ctx.get(), md.get(), params))
      << "init rejected foreign params, which breaks EVP_DigestSignInit_ex";
}

// The digest-scoped array, where rejecting an unhandled key is the correct
// behavior: we register no set_ctx_params slot, so setting one must fail rather
// than be silently dropped. This also covers the XOF-length request a non-XOF
// digest must refuse.
TEST_P(DigestTest, RejectsUnknownCtxParams) {
  MdPtr md = FetchRequired();
  ASSERT_TRUE(md);

  MdCtxPtr ctx(EVP_MD_CTX_new());
  ASSERT_TRUE(ctx);
  ASSERT_TRUE(EVP_DigestInit_ex(ctx.get(), md.get(), nullptr));

  size_t xoflen = 16;
  OSSL_PARAM params[] = {
      OSSL_PARAM_construct_size_t(OSSL_DIGEST_PARAM_XOFLEN, &xoflen),
      OSSL_PARAM_construct_end()};

  EXPECT_FALSE(EVP_MD_CTX_set_params(ctx.get(), params))
      << "provider accepted a parameter it does not implement";
}

TEST_P(DigestTest, ReportsRuntimeFipsIndicator) {
#if defined(AWSLC_FIPS)
  constexpr int kExpectedFipsIndicator = 1;
#else
  constexpr int kExpectedFipsIndicator = 0;
#endif

  MdPtr md = FetchRequired();
  MdCtxPtr ctx(EVP_MD_CTX_new());
  ASSERT_TRUE(md);
  ASSERT_TRUE(ctx);

  // Zero on both axes: FIPS notifies only unapproved services, non-FIPS never.
  UnapprovedCallCounter unapproved(libctx());

  static const unsigned char kMessage[] = "fips indicator";
  unsigned char digest[EVP_MAX_MD_SIZE];
  unsigned int digest_len = 0;
  ASSERT_TRUE(EVP_DigestInit_ex(ctx.get(), md.get(), nullptr));
  ASSERT_TRUE(EVP_DigestUpdate(ctx.get(), kMessage, sizeof(kMessage) - 1));
  ASSERT_TRUE(EVP_DigestFinal_ex(ctx.get(), digest, &digest_len));
  EXPECT_EQ(0, unapproved.count())
      << "indicator callback fired for an approved digest";

  const OSSL_PARAM *gettable = EVP_MD_CTX_gettable_params(ctx.get());
  ASSERT_NE(nullptr, gettable);
  EXPECT_NE(nullptr, OSSL_PARAM_locate_const(
                         gettable, OSSL_ALG_PARAM_FIPS_APPROVED_INDICATOR));

  EXPECT_EQ(kExpectedFipsIndicator, FipsIndicator(ctx.get()));
}

// One row per algorithm over the generic EVP_MD slots.
struct MdSpec {
  const char *name;
  int approvable;  // whether AWS-LC approves it in FIPS mode
};

constexpr MdSpec kMds[] = {
    {"MD5", 0},
    {"SHA1", 1},
    {"SHA3-224", 1},
    {"SHA3-256", 1},
    {"SHA3-384", 1},
    {"SHA3-512", 1},
};

class MdTest : public ProviderTest,
               public ::testing::WithParamInterface<MdSpec> {};

INSTANTIATE_TEST_SUITE_P(Rows, MdTest, testing::ValuesIn(kMds),
                         [](const testing::TestParamInfo<MdSpec> &info) {
                           return TestName(info.param.name);
                         });

// EVP_MD_get_flags carries the algid-absent and xof params, and algid-absent
// changes the DER OpenSSL emits for this digest inside PKI structures.
TEST_P(MdTest, MatchesDefault) {
  MdPtr ours(EVP_MD_fetch(libctx(), GetParam().name, kRequireAwslc));
  MdPtr theirs(EVP_MD_fetch(libctx(), GetParam().name, kRequireDefault));
  ASSERT_TRUE(ours);
  ASSERT_TRUE(theirs);

  EXPECT_EQ(EVP_MD_get_size(theirs.get()), EVP_MD_get_size(ours.get()));
  EXPECT_EQ(EVP_MD_get_block_size(theirs.get()),
            EVP_MD_get_block_size(ours.get()));
  EXPECT_EQ(EVP_MD_get_flags(theirs.get()), EVP_MD_get_flags(ours.get()));

  const Bytes message(200, 0x5c);
  unsigned char expected[EVP_MAX_MD_SIZE], actual[EVP_MAX_MD_SIZE];
  unsigned int expected_len = 0, actual_len = 0;
  ASSERT_TRUE(EVP_Digest(message.data(), message.size(), expected,
                         &expected_len, theirs.get(), nullptr));
  MdCtxPtr ctx(EVP_MD_CTX_new());
  ASSERT_TRUE(ctx);
  ASSERT_TRUE(EVP_DigestInit_ex(ctx.get(), ours.get(), nullptr));
  ASSERT_TRUE(EVP_DigestUpdate(ctx.get(), message.data(), 7));
  ASSERT_TRUE(
      EVP_DigestUpdate(ctx.get(), message.data() + 7, message.size() - 7));
  ASSERT_TRUE(EVP_DigestFinal_ex(ctx.get(), actual, &actual_len));
  EXPECT_EQ(Bytes(expected, expected + expected_len),
            Bytes(actual, actual + actual_len));
}

// AWS-LC's verdict on the finished digest, and the fips=yes property that
// promises one is possible.
TEST_P(MdTest, ReportsFipsApproval) {
  const int approved = kFipsBuild && GetParam().approvable;
  MdPtr md(EVP_MD_fetch(libctx(), GetParam().name, kRequireAwslc));
  MdPtr fips(
      EVP_MD_fetch(libctx(), GetParam().name, "provider=awslc,fips=yes"));
  MdCtxPtr ctx(EVP_MD_CTX_new());
  unsigned char digest[EVP_MAX_MD_SIZE];
  ASSERT_TRUE(md);
  ASSERT_TRUE(ctx);
  EXPECT_EQ(approved, fips != nullptr);
  ASSERT_TRUE(EVP_DigestInit_ex(ctx.get(), md.get(), nullptr));
  ASSERT_TRUE(EVP_DigestFinal_ex(ctx.get(), digest, nullptr));
  EXPECT_EQ(approved, FipsIndicator(ctx.get()));
}

// Default answers ssl3-ms with the SSL 3.0 handshake hash instead of a plain
// SHA-1. libssl sets it after the handshake messages; init takes it too.
TEST_F(ProviderTest, Sha1RefusesSsl3MasterSecret) {
  MdPtr md(EVP_MD_fetch(libctx(), "SHA1", kRequireAwslc));
  MdCtxPtr ctx(EVP_MD_CTX_new());
  ASSERT_TRUE(md);
  ASSERT_TRUE(ctx);
  unsigned char secret[48] = {0};
  const OSSL_PARAM params[] = {
      OSSL_PARAM_construct_octet_string(OSSL_DIGEST_PARAM_SSL3_MS, secret,
                                        sizeof(secret)),
      OSSL_PARAM_construct_end()};

  EXPECT_FALSE(EVP_DigestInit_ex2(ctx.get(), md.get(), params));
  const std::vector<ErrorRecord> ours = ProviderErrors(DrainErrors());
  ASSERT_EQ(1u, ours.size());
  EXPECT_EQ((unsigned long)AWSLC_PROV_R_INVALID_PARAMETER, ours[0].reason());
  EXPECT_EQ(OSSL_DIGEST_PARAM_SSL3_MS, ours[0].data);

  ASSERT_TRUE(EVP_DigestInit_ex(ctx.get(), md.get(), nullptr));
  EXPECT_FALSE(EVP_MD_CTX_set_params(ctx.get(), params));
}

// What the indicator callback heard, and the answer it gives. It takes no user
// argument.
struct {
  int allow;
  std::string heard;
} g_indicator;

int RecordIndicator(const char *type, const char *description,
                    const OSSL_PARAM[]) {
  g_indicator.heard += std::string(type) + " " + description + ";";
  return g_indicator.allow;
}

// AWS-LC computes MD5 without ever approving it. In FIPS mode the application's
// indicator callback hears of each digest and can refuse it, which wipes the
// output. Outside FIPS mode the callback is never called.
TEST_F(ProviderTest, UnapprovedDigestObeysIndicatorCallback) {
  MdPtr md(EVP_MD_fetch(libctx(), "MD5", kRequireAwslc));
  MdCtxPtr ctx(EVP_MD_CTX_new());
  ASSERT_TRUE(md);
  ASSERT_TRUE(ctx);
  for (int allow : {1, 0}) {
    SCOPED_TRACE(allow);
    const bool refused = kFipsBuild && !allow;
    Bytes out(EVP_MD_get_size(md.get()), 0xa5);
    ASSERT_TRUE(EVP_DigestInit_ex(ctx.get(), md.get(), nullptr));

    g_indicator = {allow, ""};
    OSSL_INDICATOR_set_callback(libctx(), RecordIndicator);
    const int finished = EVP_DigestFinal_ex(ctx.get(), out.data(), nullptr);
    OSSL_INDICATOR_set_callback(libctx(), nullptr);

    EXPECT_EQ(kFipsBuild ? "MD5 Digest;" : "", g_indicator.heard);
    EXPECT_EQ(refused ? 0 : 1, finished);
    EXPECT_EQ(refused, Bytes(out.size(), 0) == out);
    const std::vector<ErrorRecord> ours = ProviderErrors(DrainErrors());
    ASSERT_EQ(refused ? 1u : 0u, ours.size());
    if (refused) {
      EXPECT_EQ((unsigned long)AWSLC_PROV_R_UNAPPROVED_OPERATION,
                ours[0].reason());
      EXPECT_EQ("MD5", ours[0].data);
    }
  }
}

class MdSlotsTest : public ProviderTest {
 protected:
  void SetUp() override {
    ProviderTest::SetUp();
    md_.reset(EVP_MD_fetch(libctx(), "SHA3-256", kRequireAwslc));
    ASSERT_TRUE(md_);
  }

  static Bytes Finish(EVP_MD_CTX *ctx, const std::string &rest) {
    unsigned char out[EVP_MAX_MD_SIZE];
    unsigned int len = 0;
    if (!EVP_DigestUpdate(ctx, rest.data(), rest.size()) ||
        !EVP_DigestFinal_ex(ctx, out, &len)) {
      return Bytes();
    }
    return Bytes(out, out + len);
  }

  MdPtr md_;
};

// FIPS 202's SHA3-256("abc").
constexpr char kSha3_256Abc[] =
    "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532";

// A copy into an empty context takes the DUPCTX slot, and one into a context
// already running the same EVP_MD takes COPYCTX. Each copy resumes mid-stream,
// apart from its source.
TEST_F(MdSlotsTest, CopiesMidStreamAndRestarts) {
  const Bytes expected = FromHex(kSha3_256Abc);
  MdCtxPtr source(EVP_MD_CTX_new());
  MdCtxPtr empty(EVP_MD_CTX_new());
  MdCtxPtr running(EVP_MD_CTX_new());
  ASSERT_TRUE(source);
  ASSERT_TRUE(empty);
  ASSERT_TRUE(running);
  ASSERT_TRUE(EVP_DigestInit_ex(source.get(), md_.get(), nullptr));
  ASSERT_TRUE(EVP_DigestUpdate(source.get(), "a", 1));
  ASSERT_TRUE(EVP_DigestInit_ex(running.get(), md_.get(), nullptr));
  ASSERT_TRUE(EVP_DigestUpdate(running.get(), "unrelated", 9));

  ASSERT_TRUE(EVP_MD_CTX_copy_ex(empty.get(), source.get()));
  ASSERT_TRUE(EVP_MD_CTX_copy_ex(running.get(), source.get()));
  EXPECT_EQ(expected, Finish(source.get(), "bc"));
  EXPECT_EQ(expected, Finish(empty.get(), "bc"));
  EXPECT_EQ(expected, Finish(running.get(), "bc"));

  ASSERT_TRUE(EVP_DigestInit_ex(source.get(), nullptr, nullptr));
  EXPECT_EQ(expected, Finish(source.get(), "abc"));
  EXPECT_EQ(0ul, ERR_peek_error());
}

// EVP_DigestFinalXOF passes the caller's size to a fixed-length digest
// unchecked, and AWS-LC's final takes none.
TEST_F(MdSlotsTest, RefusesShortOutput) {
  constexpr unsigned char kCanary = 0xa5;
  Bytes out(EVP_MD_get_size(md_.get()), kCanary);
  MdCtxPtr ctx(EVP_MD_CTX_new());
  ASSERT_TRUE(ctx);
  ASSERT_TRUE(EVP_DigestInit_ex(ctx.get(), md_.get(), nullptr));

  EXPECT_FALSE(EVP_DigestFinalXOF(ctx.get(), out.data(), out.size() - 1));
  EXPECT_EQ(Bytes(out.size(), kCanary), out);
  const std::vector<ErrorRecord> ours = ProviderErrors(DrainErrors());
  ASSERT_EQ(1u, ours.size());
  EXPECT_EQ((unsigned long)AWSLC_PROV_R_OUTPUT_BUFFER_TOO_SMALL,
            ours[0].reason());
}

}  // namespace
}  // namespace awslc_provider_test
