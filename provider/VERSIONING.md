# Provider versioning

This document describes how `aws-lc-provider` is versioned, what its version number promises, and how
it relates to the AWS-LC build underneath it.

## Three independent numbers

A running provider has three versions. None of them implies another.

| Number | Describes | Read it from |
|---|---|---|
| Provider version | The provider's own code and behavior | The provider's `version` parameter |
| AWS-LC version | The library that does the cryptography | The provider's `buildinfo` parameter, which is AWS-LC's `awslc_version_string()` unmodified |
| FIPS version number | The AWS-LC submission a FIPS build corresponds to | AWS-LC's `FIPS_version()` |

`openssl list -providers -verbose` prints the first two. AWS-LC's own numbers are described in the
repository's top-level `VERSIONING.md`.

The provider links AWS-LC dynamically. Updating AWS-LC changes the second number, and possibly the
third, without a new provider release.

## Provider version numbers

The provider follows [Semantic Versioning](https://semver.org/), unlike AWS-LC itself. Releases are
tagged `provider-vMAJOR.MINOR.PATCH` in this repository, beside AWS-LC's own tags.

OpenSSL finds the provider through one entry point whose name and signature it defines, so there is no
C API to break. The promise is instead what an application can fetch and how it behaves:

- the algorithm names, aliases, and object identifiers it answers to
- its property names and values, such as `provider=awslc` and `fips=yes`
- the parameters each algorithm accepts and reports, and what an operation returns
- the module name `awslc` and the configuration it is activated with

| Change | Increment |
|---|---|
| Removing an algorithm, alias, or accepted parameter | Major |
| Renaming or removing a property, or the module | Major |
| The same call giving a materially different result, such as a changed default | Major |
| Adding an algorithm, alias, or parameter | Minor |
| A fix that restores the documented behavior | Patch |

Adding an algorithm can also change what an existing application runs. With the preference
`?provider=awslc`, a name the provider did not answer went to OpenSSL's default provider, and once the
provider answers it the same call runs in AWS-LC. Release notes list every added name for this reason.

Error codes and reason strings are not part of the promise. Whether a call succeeds is; which error
explains a failure may change in any release.

Versions below `1.0.0` promise none of this.

## Compatibility with AWS-LC

A provider build needs an AWS-LC with the same soname that exports every symbol it was built against,
which means the AWS-LC it was built from or a later one with a compatible ABI. AWS-LC keeps its ABI
stable only on its LTS branches. Against a rolling mainline release, rebuild the provider with each
AWS-LC update.

The FIPS module boundary lies inside AWS-LC, so a provider release does not by itself change which
FIPS submission is in use.
