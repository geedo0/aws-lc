// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

#ifndef AWSLC_PROVIDER_BOUNDARY_OPERATIONS_RSA_H
#define AWSLC_PROVIDER_BOUNDARY_OPERATIONS_RSA_H

// The RSA entry points the back side implements.

#include "boundary/operations/signature.h"
#include "boundary/utils.h"

#if defined(__cplusplus)
extern "C" {
#endif

// RSA key components, in the order OpenSSL exports them.
typedef enum {
  AWSLC_PROV_RSA_N = 0,
  AWSLC_PROV_RSA_E,
  AWSLC_PROV_RSA_D,
  AWSLC_PROV_RSA_P,
  AWSLC_PROV_RSA_Q,
  AWSLC_PROV_RSA_DMP1,
  AWSLC_PROV_RSA_DMQ1,
  AWSLC_PROV_RSA_IQMP,
  AWSLC_PROV_RSA_COMPONENT_COUNT
} AWSLC_PROV_RSA_COMPONENT;

#define AWSLC_PROV_RSA_CRT_COUNT \
  (AWSLC_PROV_RSA_COMPONENT_COUNT - AWSLC_PROV_RSA_P)

// An RSA-PSS key's restrictions, RFC 4055 RSASSA-PSS-params: the only digest
// and MGF1 digest it signs with, by any name awslc_prov_digest_canonical_name
// accepts, and its minimum salt length.
typedef struct {
  const char *digest;
  const char *mgf1_digest;
  int saltlen;
} AWSLC_PROV_RSA_PSS_PARAMS;

// RFC 4055 RSASSA-PSS-params defaults, which a restriction takes for each field
// it omits. The digest default applies to the MGF1 digest too.
#define AWSLC_PROV_RSA_PSS_DEFAULT_DIGEST "SHA1"
#define AWSLC_PROV_RSA_PSS_DEFAULT_SALTLEN 20

// Whether AWS-LC accepts |pss| as an RSA-PSS key's restrictions.
int awslc_prov_be_rsa_pss_params_supported(
    const AWSLC_PROV_RSA_PSS_PARAMS *pss);

// A new RSA key from |components|, where a NULL |data| is an absent component.
// The present set must include n and e, and d if it includes more. With d but
// not all of the rest, the key is made from n, e, and d, plus p and q if both
// are present. Any other set, or values AWS-LC rejects or cannot use, return
// NULL. A non-NULL |pss| makes AWS-LC enforce those restrictions on every
// signature the key makes, and requires n and e or all eight components, with e
// of at most 33 bits.
void *awslc_prov_be_rsa_new(
    const AWSLC_PROV_BN_BYTES components[AWSLC_PROV_RSA_COMPONENT_COUNT],
    const AWSLC_PROV_RSA_PSS_PARAMS *pss);

// A new RSA key holding only |rsa|'s n and e, restricted by |pss| as
// awslc_prov_be_rsa_new is.
void *awslc_prov_be_rsa_new_public(const void *rsa,
                                   const AWSLC_PROV_RSA_PSS_PARAMS *pss);

void awslc_prov_be_rsa_free(void *rsa);
int awslc_prov_be_rsa_up_ref(void *rsa);

// |rsa|'s |component| as a BIGNUM that lives as long as |rsa|, or NULL when
// the key lacks it.
const void *awslc_prov_be_rsa_get0(const void *rsa,
                                   AWSLC_PROV_RSA_COMPONENT component);

// Zero for a NULL |rsa|.
unsigned awslc_prov_be_rsa_bits(const void *rsa);
unsigned awslc_prov_be_rsa_size(const void *rsa);
unsigned awslc_prov_be_rsa_security_bits(const void *rsa);

int awslc_prov_be_rsa_check_keypair(void *rsa);
int awslc_prov_be_rsa_check_public(const void *rsa);
int awslc_prov_be_rsa_check_private(const void *rsa);

// A key generation progress report, as BN_GENCB_call makes. Returning 0 aborts
// the generation.
typedef int (*AWSLC_PROV_GEN_PROGRESS)(int event, int n, void *arg);

// A new two-prime key with e = 65537 by FIPS 186-5 key generation, restricted
// by |pss| as awslc_prov_be_rsa_new is, or NULL. AWS-LC refuses a |bits| under
// 2048 or not a multiple of 128. A NULL |progress| reports nothing.
void *awslc_prov_be_rsa_generate(unsigned bits,
                                 const AWSLC_PROV_RSA_PSS_PARAMS *pss,
                                 AWSLC_PROV_GEN_PROGRESS progress, void *arg);

typedef enum {
  AWSLC_PROV_RSA_PADDING_PKCS1 = 1,
  AWSLC_PROV_RSA_PADDING_NONE,
  AWSLC_PROV_RSA_PADDING_PSS,
  AWSLC_PROV_RSA_PADDING_OAEP,
  // Decryption only: PKCS#1 v1.5 around the premaster secret of a TLS RSA key
  // exchange.
  AWSLC_PROV_RSA_PADDING_TLS_PREMASTER,
} AWSLC_PROV_RSA_PADDING;

// The special PSS salt lengths. Any non-negative value is an exact length.
//
//   DIGEST           the digest's length
//   AUTO             signing: the maximum; verifying: whatever was used
//   MAX              the maximum, and on verify exactly the maximum
//   AUTO_DIGEST_MAX  signing: the digest's length, or the maximum if smaller;
//                    verifying: whatever was used
#define AWSLC_PROV_RSA_PSS_SALTLEN_DIGEST (-1)
#define AWSLC_PROV_RSA_PSS_SALTLEN_AUTO (-2)
#define AWSLC_PROV_RSA_PSS_SALTLEN_MAX (-3)
#define AWSLC_PROV_RSA_PSS_SALTLEN_AUTO_DIGEST_MAX (-4)

// An RSA signature, for boundary/operations/signature.h: a new |operation| over
// |rsa|, holding its own reference to it. |pss_key| gives the key RSA-PSS
// semantics: PSS padding only, under any restrictions AWS-LC attached to |rsa|.
// |digest| is required for the digest operations and ignored by the others.
// Salt length starts at AUTO_DIGEST_MAX, or at a restricted key's minimum.
void *awslc_prov_be_rsa_sig_new(void *rsa, int pss_key,
                                AWSLC_PROV_SIGNATURE_OPERATION operation,
                                const char *digest);
// As above, over the key of the RSA signature |sig|, and nothing else of it.
void *awslc_prov_be_rsa_sig_renew(const void *sig,
                                  AWSLC_PROV_SIGNATURE_OPERATION operation,
                                  const char *digest);

int awslc_prov_be_rsa_sig_set_padding(void *sig,
                                      AWSLC_PROV_RSA_PADDING padding);
// Fails in a digest operation, whose digest is fixed at creation.
int awslc_prov_be_rsa_sig_set_digest(void *sig, const char *digest);
int awslc_prov_be_rsa_sig_set_mgf1_digest(void *sig, const char *digest);
int awslc_prov_be_rsa_sig_set_pss_saltlen(void *sig, int saltlen);

// Zero when AWS-LC reports a padding mode not in AWSLC_PROV_RSA_PADDING.
int awslc_prov_be_rsa_sig_padding(const void *sig);
// The OpenSSL canonical name, or NULL when there is none.
const char *awslc_prov_be_rsa_sig_mgf1_digest(const void *sig);
// The salt length as last set, special values unresolved.
int awslc_prov_be_rsa_sig_pss_saltlen(const void *sig);

// Write the DER AlgorithmIdentifier of the signature the current parameters
// make into |out_size| bytes at |out|. A NULL |out| sets |*out_len| to the
// length; an |out_size| short of it fails.
int awslc_prov_be_rsa_sig_get_algorithm_id(const void *sig, unsigned char *out,
                                           size_t out_size, size_t *out_len);

// RFC 8017 appendix A.2.1's default OAEP digest.
#define AWSLC_PROV_RSA_OAEP_DEFAULT_DIGEST "SHA1"

// The length of a TLS RSA premaster secret, RFC 5246 section 7.4.7.1.
#define AWSLC_PROV_TLS_PREMASTER_SIZE 48

// How to encrypt or decrypt. A field its padding does not use is ignored.
typedef struct {
  AWSLC_PROV_RSA_PADDING padding;
  // OAEP, which requires |oaep_digest|. A NULL |mgf1_digest| is the same
  // digest.
  const char *oaep_digest;
  const char *mgf1_digest;
  unsigned char *oaep_label;
  size_t oaep_label_len;
  // TLS_PREMASTER. The version the ClientHello offered, which the premaster
  // secret must carry. A non-zero |tls_negotiated_version| is accepted too.
  unsigned tls_client_version;
  unsigned tls_negotiated_version;
} AWSLC_PROV_RSA_CRYPT_PARAMS;

// Whether AWS-LC encrypts to, or decrypts with, a key of |rsa|'s type, which
// is RSA-PSS when |pss_key|.
int awslc_prov_be_rsa_crypt_supported(void *rsa, int pss_key, int encrypting);

// A NULL |out| sets |*out_len| to the most either writes. On failure
// |*out_len| is unchanged.
int awslc_prov_be_rsa_encrypt(void *rsa,
                              const AWSLC_PROV_RSA_CRYPT_PARAMS *params,
                              unsigned char *out, size_t *out_len,
                              size_t out_size, const unsigned char *in,
                              size_t in_len);
// With TLS_PREMASTER |out_size| must be at least AWSLC_PROV_TLS_PREMASTER_SIZE,
// and a premaster secret with bad padding or a wrong version succeeds with a
// random one in its place. Nothing else, timing included, tells the two apart.
int awslc_prov_be_rsa_decrypt(void *rsa,
                              const AWSLC_PROV_RSA_CRYPT_PARAMS *params,
                              unsigned char *out, size_t *out_len,
                              size_t out_size, const unsigned char *in,
                              size_t in_len);

#if defined(__cplusplus)
}  // extern "C"
#endif

#endif  // AWSLC_PROVIDER_BOUNDARY_OPERATIONS_RSA_H
