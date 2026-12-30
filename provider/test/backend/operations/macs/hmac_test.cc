// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

// HMAC_Final takes no output size, so the back side bounds it. libcrypto
// refuses a short buffer before the provider sees it, which leaves this to be
// tested directly.

#include <gtest/gtest.h>

#include <memory>
#include <vector>

#include "boundary/operations/hmac.h"

namespace {

TEST(BackendHmacTest, RejectsUndersizedOutputWithoutWriting) {
  constexpr unsigned char kCanary = 0xa5;
  constexpr unsigned char kKey[] = {'k', 'e', 'y'};
  std::unique_ptr<void, decltype(&awslc_prov_be_hmac_free)> ctx(
      awslc_prov_be_hmac_new(), awslc_prov_be_hmac_free);
  ASSERT_TRUE(ctx);
  ASSERT_TRUE(
      awslc_prov_be_hmac_init(ctx.get(), "SHA2-256", kKey, sizeof(kKey)));

  // Only the reported size is short, so a broken bound cannot overrun |out|.
  std::vector<unsigned char> out(32, kCanary);
  size_t len = 0;
  EXPECT_FALSE(
      awslc_prov_be_hmac_final(ctx.get(), out.data(), &len, out.size() - 1));
  EXPECT_EQ(out.size(), len);
  EXPECT_EQ(std::vector<unsigned char>(32, kCanary), out);

  // The refusal came before AWS-LC, so the MAC can still be finished.
  EXPECT_TRUE(
      awslc_prov_be_hmac_final(ctx.get(), out.data(), &len, out.size()));
}

}  // namespace
