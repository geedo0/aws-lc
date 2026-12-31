// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

#include <openssl/core_names.h>
#include <openssl/params.h>
#include <openssl/prov_ssl.h>

#include <strings.h>

#include "boundary/utils.h"
#include "frontend/provider.h"

// libssl ignores a TLS-SIGALG entry unless the provider advertising it is also
// the one its key type is fetched from. Every key manager this provider serves
// for a signature scheme libssl does not build in needs a row here, or TLS
// loses the scheme.
static const struct {
  const char *iana_name;
  const char *name;
  const char *oid;
  unsigned int code_point;
  unsigned int security_bits;
} awslc_prov_tls_sigalgs[] = {
    {"mldsa44", "ML-DSA-44", "2.16.840.1.101.3.4.3.17", 0x0904, 128},
    {"mldsa65", "ML-DSA-65", "2.16.840.1.101.3.4.3.18", 0x0905, 192},
    {"mldsa87", "ML-DSA-87", "2.16.840.1.101.3.4.3.19", 0x0906, 256},
};

int awslc_prov_get_capabilities(void *provctx, const char *capability,
                                OSSL_CALLBACK *callback, void *arg) {
  // For these version bounds 0 means unbounded and -1 means unsupported.
  int min_tls = TLS1_3_VERSION;
  int max_tls = 0;
  int no_dtls = -1;

  (void)provctx;
  // A capability with nothing to report still succeeds: libssl asks every
  // provider for TLS-GROUP, and SSL_CTX_new fails if any of them returns 0.
  if (strcasecmp(capability, "TLS-SIGALG") != 0) {
    return 1;
  }
  for (size_t i = 0; i < AWSLC_PROV_COUNT(awslc_prov_tls_sigalgs); i++) {
    unsigned int code_point = awslc_prov_tls_sigalgs[i].code_point;
    unsigned int security_bits = awslc_prov_tls_sigalgs[i].security_bits;
    const OSSL_PARAM params[] = {
        OSSL_PARAM_construct_utf8_string(
            OSSL_CAPABILITY_TLS_SIGALG_IANA_NAME,
            (char *)awslc_prov_tls_sigalgs[i].iana_name, 0),
        OSSL_PARAM_construct_utf8_string(OSSL_CAPABILITY_TLS_SIGALG_NAME,
                                         (char *)awslc_prov_tls_sigalgs[i].name,
                                         0),
        OSSL_PARAM_construct_utf8_string(OSSL_CAPABILITY_TLS_SIGALG_OID,
                                         (char *)awslc_prov_tls_sigalgs[i].oid,
                                         0),
        OSSL_PARAM_construct_uint(OSSL_CAPABILITY_TLS_SIGALG_CODE_POINT,
                                  &code_point),
        OSSL_PARAM_construct_uint(OSSL_CAPABILITY_TLS_SIGALG_SECURITY_BITS,
                                  &security_bits),
        OSSL_PARAM_construct_int(OSSL_CAPABILITY_TLS_SIGALG_MIN_TLS, &min_tls),
        OSSL_PARAM_construct_int(OSSL_CAPABILITY_TLS_SIGALG_MAX_TLS, &max_tls),
        OSSL_PARAM_construct_int(OSSL_CAPABILITY_TLS_SIGALG_MIN_DTLS, &no_dtls),
        OSSL_PARAM_construct_int(OSSL_CAPABILITY_TLS_SIGALG_MAX_DTLS, &no_dtls),
        OSSL_PARAM_construct_end()};

    if (!callback(params, arg)) {
      return 0;
    }
  }
  return 1;
}
