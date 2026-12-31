# Adding an algorithm to the provider

Follow this to add an algorithm to `aws-lc-provider`, whether by hand or with a coding agent. AWS-LC's
own contribution rules are in the repository's top-level `CONTRIBUTING.md`.

The provider implements no cryptography. If AWS-LC has no public function for some part of an
algorithm, add that function to AWS-LC first, or leave the algorithm to OpenSSL's default provider.

## Before writing code

1. Read `boundary.h`. It explains why the source is split in two and where a declaration goes.
2. Read OpenSSL's implementation of the algorithm under `providers/implementations/`, and the code that
   calls it in `crypto/evp/`. A slot's type in `core_dispatch.h` gives its shape. What its callers pass
   and expect is the contract, and the two differ more often than the documentation says.
3. Find the AWS-LC functions, and check that `crypto/libcrypto.txt` lists each one as `PUBLIC`. Read
   their source as well as the header: whether they check the output pointer, whether the return value
   reports failure, and what state they leave a context in.
4. Find out whether AWS-LC reports the operation as FIPS approved. Search `crypto/fipsmodule/` for
   `FIPS_service_indicator_update_state`: digests, key wrap, and ML-DSA call it themselves, and most
   others call it through `service_indicator/service_indicator.c`. Check each function you will call,
   because two that give the same answer can differ. For signatures, `EVP_DigestSign` is approved and
   `EVP_PKEY_sign` is not.
5. Pick the closest algorithm already here and follow its shape. If the shared code lacks something the
   algorithm needs, extend it in the same commit.

| Operation | Shared code | A small example |
|---|---|---|
| Digest | `operations/digests/digests.c`: every slot, over a fixed-length `EVP_MD`. SHA-2 has its own | `md5.c` |
| Cipher | `operations/ciphers/ciphers.c`: every slot, over an `EVP_CIPHER` | `aes.c` |
| AEAD cipher | `operations/ciphers/aead.c` | the GCM rows in `aes.c` |
| KDF | `operations/kdfs/kdfs.c`: the context and its inputs | `tls1_prf.c` |
| MAC | None | `hmac.c` |
| Key management | `evp_pkey.c` on each side: every slot, for a key AWS-LC holds in an `EVP_PKEY` with raw encodings | `keymgmt/ecx.c` |
| Signature | `evp_pkey.c`: the context, for those same keys. `operations/signature/signature.c`: the context and most slots for RSA and EC keys | `ed25519.c` |
| Key exchange, KEM | `evp_pkey.c`: the context, for those same keys | `x25519.c` |

Move code into a shared file when a second algorithm needs it, not before.

## The pieces

Work through these in order. A family is what `ALGORITHM_SUPPORT.md` gives one row. Most of these are a
small block beside its siblings, and some may already be there: `names.h` has names that other
algorithms needed first.

| Step | File |
|---|---|
| Names, copied exactly from OpenSSL's `providers/implementations/include/prov/names.h` | `boundary/names.h` |
| Backend declarations, in plain C types | `boundary/operations/<family>.h` |
| AWS-LC calls | `backend/operations/<operation>/<family>.c` |
| Dispatch slots and table | `frontend/operations/<operation>/<family>.c` |
| Table declaration | the operation's or family's frontend header |
| Registry row and its property string | `frontend/registry.c` |
| Sources, front and back | `CMakeLists.txt` |
| Inventory row | `test/frontend/reachability_test.cc` |
| Tests | `test/frontend/operations/<operation>/<family>_test.cc` |
| Name, for users | `ALGORITHM_SUPPORT.md` |
| Any difference from OpenSSL's default provider, for users | `README.md` |

## Rules

**Parameters**

- OpenSSL picks a provider before it knows the parameters, and never retries with another. A parameter
  this provider refuses is a failure for the application, so serve what AWS-LC can serve.
- Refuse what cannot be honored, and name the parameter in the error. A parameter that is ignored gives
  a wrong answer that no error reports.
- An array passed to an init slot can belong to somebody else. A digest's init receives the parameters
  of the signature that uses it. Ignore names the slot does not declare, there and in `set_ctx_params`,
  unless ignoring one changes the answer.
- Declare exactly the parameters the slot handles. libcrypto reads those lists to decide how to ask for a
  value. `EVP_DigestFinal_ex` fails for an extendable-output digest that does not list `size`.
- Check which settings OpenSSL's init resets and which it keeps.
- Read octet strings with `awslc_prov_param_get_octets`, and digest names with
  `awslc_prov_param_get_digest`. Callers can pass NULL data, and OpenSSL's own getters crash on some of it.

**Buffers**

- Check the output size in the frontend. Most AWS-LC functions take none.
- Where OpenSSL's slot treats a NULL output as a question about size, answer it without computing
  anything. Not every slot does: to a cipher it means additional data, and a digest refuses it.
- Wipe the output when an operation fails after writing to it.

**Errors and FIPS**

- Bracket every call into AWS-LC as `frontend/provider.h` describes. It lists the three ways to close the
  bracket and when each applies.
- Use `AWSLC_PROV_FIPS_PROPERTIES` only when AWS-LC can approve the algorithm.
- Report the verdict AWS-LC gives. If AWS-LC leaves a function unapproved on purpose, so does the
  provider. Work the verdict out here only where AWS-LC has the rule but its streaming functions never
  apply it, as with AES-GCM, and test each condition.
- An operation that hands back output in pieces with no final call reports a verdict for each piece.

**Keys**

- Refuse a key at import or generation if no operation could ever use it.
- Let AWS-LC decide whether a key is valid. Do not write a second copy of its checks.

**Comments**

- State what a reader cannot see from the code: a caller's surprising behavior, or a contract between
  the two sides. Leave out history and comparisons with rejected designs.

## Tests

Test that the right AWS-LC function runs with the caller's inputs, and that its answer comes back in
OpenSSL's form. AWS-LC's own tests cover the cryptography.

- Require `provider=awslc` in the test, or check which provider served it. Under `?provider=awslc` a broken
  algorithm falls back to the default provider and the test passes.
- Compare with the default provider in both directions. For key types, sign with one and verify with the
  other.
- Give each input its own case whose result changes when that input is dropped.
- Compare the parameters both providers declare, and spell out each intended difference.
- Check the FIPS indicator for one approved and one unapproved use.
- Add rows to an existing parameterized test, where they fit, before writing a new one.

Run the whole suite, not only the new tests. Default's own algorithms fetch digests without naming a
provider, so a new digest can start running inside default's ML-KEM or ML-DSA and change what other tests
see.

Then break the code on purpose, once for each thing the tests claim: drop an input, skip a size check,
swap in a sibling algorithm. A change that leaves the tests green has found a missing test, or code that
nothing can reach. Try each one with and without `-DFIPS=1`, since only the FIPS build notices a wrong
verdict.

OpenSSL's vectors are a useful extra check, but they pass just as well on the default provider. Copy the
algorithm's cases into a file of their own and require this provider. From this repository's root, with
`evp_test` from an OpenSSL source build:

```bash
OPENSSL_MODULES=build/provider evp_test -config provider/test/provider.cnf \
  -propquery provider=awslc <vector file>
```

`-propquery` makes a provider that did not load an error. It also fails a file that mixes in algorithms
this provider does not have, as most of OpenSSL's do. `evp_test` fails an algorithm that reports itself
unapproved, such as X25519, unless the case says `Unapproved = 1`. Put no libcrypto directory on the
loader path: on macOS OpenSSL then fails to load this provider.

## Before sending it

- Both test binaries pass with and without `-DFIPS=1`, each built as `README.md` describes. Some code
  only runs in one of them.
- `tests/ci/run_aws_lc_provider_tests.sh` passes on Linux, with and without `--fips`. It builds with
  versioned symbols and checks what the module links to. A module bound to OpenSSL instead of AWS-LC still
  returns correct answers, so no other test finds it. If you have no Linux machine, say so in the pull
  request; CI runs it.
- Changed lines follow the repository's `.clang-format`, except the tables in `registry.c`.
- The commit holds one algorithm, or one family.
