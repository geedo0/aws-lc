#!/usr/bin/env bash
# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0 OR ISC

# Times the same operations in AWS-LC directly, in OpenSSL's default provider,
# and in OpenSSL with the awslc provider preferred, then compares them with
# AWS-LC directly.
#
#   util/compare_provider_speed.sh BUILD_DIR [speed arguments]
#
# BUILD_DIR is configured with -DBUILD_AWSLC_PROVIDER=ON and
# -DBENCHMARK_LIBS=ossl_bm:OPENSSL_INSTALL_DIR. The default filter covers one
# operation of each kind. A filter must select operations that all three can
# run, or the comparison fails.

set -euo pipefail

build_dir="$1"
shift

prefetch=()
speed_args=()
filter=(-filter "SHA-256,EVP-AES-256-CTR,EVP-AES-256-GCM,HMAC-SHA256-OneShot,HKDF,DigestSign,EVP ECDH X")
for arg in "$@"; do
  if [[ "${arg}" == "-prefetch" ]]; then
    # AWS-LC has nothing to fetch.
    prefetch=(-prefetch)
    continue
  fi
  if [[ "${arg}" == "-filter" ]]; then filter=(); fi
  speed_args+=("${arg}")
done
speed_args=(-json ${filter[@]+"${filter[@]}"} ${speed_args[@]+"${speed_args[@]}"})

# A build with ENABLE_DIST_PKG renames bssl.
bssl="${build_dir}/tool/aws-lc-bssl"
if [[ ! -x "${bssl}" ]]; then bssl="${build_dir}/tool/bssl"; fi

results="$(mktemp -d)"
trap 'rm -rf "${results}"' EXIT

"${bssl}" speed "${speed_args[@]}" > "${results}/aws-lc.json"
for provider in default awslc; do
  OPENSSL_MODULES="${build_dir}/provider" "${build_dir}/tool/ossl_bm" \
    -provider "${provider}" ${prefetch[@]+"${prefetch[@]}"} "${speed_args[@]}" \
    > "${results}/openssl-${provider}.json"
done

cd "${results}"
go run "${OLDPWD}/util/compare_benchmarks.go" -baseline aws-lc.json openssl-default.json openssl-awslc.json
