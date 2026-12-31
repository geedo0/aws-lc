# The AWS-LC OpenSSL provider. Off by default: it needs OpenSSL's provider
# headers, which AWS-LC's own tree does not carry.

if(NOT BUILD_SHARED_LIBS)
  message(FATAL_ERROR
    "BUILD_AWSLC_PROVIDER requires BUILD_SHARED_LIBS.")
endif()

if(OPENSSL_ROOT_DIR)
  find_path(OPENSSL_INCLUDE_DIR NAMES openssl/ssl.h
    PATHS "${OPENSSL_ROOT_DIR}" PATH_SUFFIXES include NO_DEFAULT_PATH)
  find_library(OPENSSL_CRYPTO_LIBRARY NAMES crypto
    PATHS "${OPENSSL_ROOT_DIR}" PATH_SUFFIXES lib lib64 lib/${CMAKE_LIBRARY_ARCHITECTURE}
    NO_DEFAULT_PATH)
  if(NOT OPENSSL_INCLUDE_DIR OR NOT OPENSSL_CRYPTO_LIBRARY)
    message(FATAL_ERROR
      "OPENSSL_ROOT_DIR (${OPENSSL_ROOT_DIR}) must be the install prefix of an "
      "OpenSSL 3.5+ build. Found include: ${OPENSSL_INCLUDE_DIR}, "
      "libcrypto: ${OPENSSL_CRYPTO_LIBRARY}")
  endif()
endif()
find_package(OpenSSL REQUIRED COMPONENTS Crypto)

if(NOT OPENSSL_VERSION)
  message(WARNING
    "Could not determine the OpenSSL version at ${OPENSSL_INCLUDE_DIR}; "
    "the provider needs 3.5 or later.")
elseif(OPENSSL_VERSION VERSION_LESS "3.5")
  message(FATAL_ERROR
    "The provider requires OpenSSL 3.5 or later; found ${OPENSSL_VERSION} at "
    "${OPENSSL_INCLUDE_DIR}.")
endif()

message(STATUS "aws-lc-provider: building against OpenSSL ${OPENSSL_VERSION} "
  "(headers: ${OPENSSL_INCLUDE_DIR})")

# The two object libraries below exist because OpenSSL's and AWS-LC's headers
# cannot share a translation unit. Their include paths are disjoint.

# Front side: OpenSSL's headers only.
add_library(awslc_provider_front OBJECT
  frontend/capabilities.c
  frontend/provider.c
  frontend/registry.c
  frontend/errors.c
  frontend/evp_pkey.c
  frontend/utils.c
  frontend/operations/rsa.c
  frontend/operations/asymciphers/rsa.c
  frontend/operations/ciphers/aead.c
  frontend/operations/ciphers/aes.c
  frontend/operations/ciphers/aes_wrap.c
  frontend/operations/ciphers/chacha20_poly1305.c
  frontend/operations/ciphers/ciphers.c
  frontend/operations/digests/digests.c
  frontend/operations/digests/md5.c
  frontend/operations/digests/sha1.c
  frontend/operations/digests/sha2.c
  frontend/operations/digests/sha3.c
  frontend/operations/kdfs/hkdf.c
  frontend/operations/kdfs/kdfs.c
  frontend/operations/kdfs/pbkdf2.c
  frontend/operations/kdfs/scrypt.c
  frontend/operations/kdfs/tls1_prf.c
  frontend/operations/kem/mlkem.c
  frontend/operations/keyexch/ecdh.c
  frontend/operations/keyexch/x25519.c
  frontend/operations/keymgmt/ec.c
  frontend/operations/keymgmt/ecx.c
  frontend/operations/keymgmt/mldsa.c
  frontend/operations/keymgmt/mlkem.c
  frontend/operations/keymgmt/rsa.c
  frontend/operations/macs/hmac.c
  frontend/operations/signature/ecdsa.c
  frontend/operations/signature/ed25519.c
  frontend/operations/signature/mldsa.c
  frontend/operations/signature/rsa.c
  frontend/operations/signature/signature.c)
set_target_properties(awslc_provider_front PROPERTIES POSITION_INDEPENDENT_CODE ON)
# Replace the directory-level AWS-LC include paths inherited from the parent.
set_property(TARGET awslc_provider_front PROPERTY INCLUDE_DIRECTORIES
  "${OPENSSL_INCLUDE_DIR}"
  "${CMAKE_CURRENT_SOURCE_DIR}")

# Back side: AWS-LC's headers only.
add_library(awslc_provider_back OBJECT
  backend/mem.c
  backend/info.c
  backend/errors.c
  backend/evp_pkey.c
  backend/rand.c
  backend/utils.c
  backend/operations/rsa.c
  backend/operations/asymciphers/rsa.c
  backend/operations/ciphers/aead.c
  backend/operations/ciphers/aes.c
  backend/operations/ciphers/aes_wrap.c
  backend/operations/ciphers/chacha20_poly1305.c
  backend/operations/ciphers/ciphers.c
  backend/operations/digests/digests.c
  backend/operations/digests/md5.c
  backend/operations/digests/sha1.c
  backend/operations/digests/sha2.c
  backend/operations/digests/sha3.c
  backend/operations/kdfs/hkdf.c
  backend/operations/kdfs/pbkdf2.c
  backend/operations/kdfs/scrypt.c
  backend/operations/kdfs/tls1_prf.c
  backend/operations/kem/mlkem.c
  backend/operations/keyexch/ecdh.c
  backend/operations/keyexch/x25519.c
  backend/operations/keymgmt/ec.c
  backend/operations/keymgmt/rsa.c
  backend/operations/macs/hmac.c
  backend/operations/signature/ecdsa.c
  backend/operations/signature/ed25519.c
  backend/operations/signature/mldsa.c
  backend/operations/signature/rsa.c
  backend/operations/signature/signature.c)
set_target_properties(awslc_provider_back PROPERTIES POSITION_INDEPENDENT_CODE ON)
target_add_awslc_include_paths(TARGET awslc_provider_back SCOPE PRIVATE)
target_include_directories(awslc_provider_back PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")

option(AWSLC_PROVIDER_COVERAGE
  "Instrument the provider, and not AWS-LC, for Clang source-based coverage." OFF)
if(AWSLC_PROVIDER_COVERAGE)
  foreach(side awslc_provider_front awslc_provider_back)
    target_compile_options(${side} PRIVATE
      -fprofile-instr-generate -fcoverage-mapping)
  endforeach()
  add_link_options(-fprofile-instr-generate)
endif()

# The loadable module. OpenSSL resolves a provider by bare name against
# MODULESDIR, so the artifact must be named awslc with the platform's module
# suffix and no "lib" prefix.
add_library(awslc_provider MODULE
  $<TARGET_OBJECTS:awslc_provider_front>
  $<TARGET_OBJECTS:awslc_provider_back>)
set_target_properties(awslc_provider PROPERTIES
  OUTPUT_NAME "awslc"
  PREFIX "")

# This explicitly links the AWS-LC crypto target from within this CMake project
# rather than a system OpenSSL resolution.
target_link_libraries(awslc_provider PRIVATE crypto)

if(APPLE)
  # OpenSSL's module loader appends .dylib on macOS, while CMake normally gives
  # a MODULE library the .so suffix.
  set_target_properties(awslc_provider PROPERTIES SUFFIX ".dylib")
  # Two libraries named libcrypto.dylib cannot be told apart here, so the OpenSSL
  # symbols the front side calls stay undefined until the module is loaded.
  target_link_options(awslc_provider PRIVATE "-Wl,-undefined,dynamic_lookup")
endif()

if(UNIX AND NOT APPLE)
  # OpenSSL's libcrypto, for the OSSL_PARAM_* functions the front side calls. The
  # module must name it: Python, Ruby, and Perl load OpenSSL into a scope that
  # only its own dependents can search. It follows AWS-LC on the link line so that
  # AWS-LC supplies every name both export.
  target_link_libraries(awslc_provider PRIVATE "${OPENSSL_CRYPTO_LIBRARY}")

  # AWS-LC registers thread-exit destructors, so it must stay mapped after
  # OpenSSL unloads the module.
  target_link_options(awslc_provider PRIVATE "-Wl,-z,nodelete")

  # The front side must not import names AWS-LC exports. Backend objects define
  # the complete set of AWS-LC imports expected in the final ELF.
  add_custom_target(awslc_provider_linkage_test
    COMMAND bash "${CMAKE_CURRENT_SOURCE_DIR}/test/verify_linkage.sh"
      "$<TARGET_FILE:awslc_provider>"
      "${CMAKE_SOURCE_DIR}/crypto/libcrypto.txt"
      "$<TARGET_OBJECTS:awslc_provider_back>"
      "$<TARGET_OBJECTS:awslc_provider_front>"
    DEPENDS awslc_provider
    VERBATIM)
endif()

# A provider needs to expose only OSSL_provider_init. Anything else it exposes is
# surface a consumer could bind to by accident and that we would then owe
# compatibility on. The entry point carries an explicit visibility attribute so
# hiding everything else does not hide it too.
set_target_properties(awslc_provider PROPERTIES C_VISIBILITY_PRESET hidden)

set(AWSLC_PROVIDER_MODULESDIR "${CMAKE_INSTALL_LIBDIR}/ossl-modules" CACHE STRING
  "Install directory of the provider module.")
install(TARGETS awslc_provider LIBRARY DESTINATION "${AWSLC_PROVIDER_MODULESDIR}")

if(BUILD_TESTING AND NOT ANDROID)
  # Two test binaries, for the same reason there are two object libraries: one
  # links OpenSSL's libcrypto and one links AWS-LC's, and a single binary linking
  # both would be the collision this design exists to avoid.
  #
  # awslc_provider_test drives the public EVP API against OpenSSL's libcrypto and
  # reaches AWS-LC only through the provider the loader brings in. That is the
  # arrangement a real consumer has.
  add_executable(awslc_provider_test
    test/test_main.cc
    test/frontend/provider_test.cc
    test/frontend/rand_test.cc
    test/frontend/reachability_test.cc
    test/frontend/thread_test.cc
    test/frontend/operations/asymciphers/rsa_test.cc
    test/frontend/operations/ciphers/aead_test.cc
    test/frontend/operations/ciphers/aes_test.cc
    test/frontend/operations/ciphers/aes_wrap_test.cc
    test/frontend/operations/ciphers/ciphers_test.cc
    test/frontend/operations/digests/digests_test.cc
    test/frontend/operations/digests/sha2_test.cc
    test/frontend/operations/kdfs/hkdf_test.cc
    test/frontend/operations/kdfs/pbkdf2_test.cc
    test/frontend/operations/kdfs/scrypt_test.cc
    test/frontend/operations/kdfs/tls1_prf_test.cc
    test/frontend/operations/kem/mlkem_test.cc
    test/frontend/operations/keyexch/ecdh_test.cc
    test/frontend/operations/keyexch/x25519_test.cc
    test/frontend/operations/keymgmt/ec_test.cc
    test/frontend/operations/keymgmt/ecx_test.cc
    test/frontend/operations/keymgmt/mldsa_test.cc
    test/frontend/operations/keymgmt/mlkem_test.cc
    test/frontend/operations/keymgmt/rsa_test.cc
    test/frontend/operations/macs/hmac_test.cc
    test/frontend/operations/signature/ecdsa_test.cc
    test/frontend/operations/signature/ed25519_test.cc
    test/frontend/operations/signature/mldsa_test.cc
    test/frontend/operations/signature/rsa_test.cc)

  # Replace the directory-level AWS-LC include paths inherited from the parent.
  set_property(TARGET awslc_provider_test PROPERTY INCLUDE_DIRECTORIES
    "${OPENSSL_INCLUDE_DIR}"
    "${CMAKE_CURRENT_SOURCE_DIR}")

  # The suite drives the public OpenSSL 3.x EVP API with the provider loaded, so
  # it is the one component that links OpenSSL's libcrypto rather than AWS-LC's.
  # It reaches the provider only through dlopen, never by linking it.
  target_link_libraries(awslc_provider_test
    boringssl_gtest
    OpenSSL::Crypto
    Threads::Threads
    ${CMAKE_DL_LIBS})

  # The test binary needs the provider built, but must not link it.
  add_dependencies(awslc_provider_test awslc_provider)

  # Where the freshly built provider is, so the fixture can point OpenSSL at it
  # without depending on an install step.
  target_compile_definitions(awslc_provider_test PRIVATE
    "AWSLC_PROVIDER_MODULE_DIR=\"$<TARGET_FILE_DIR:awslc_provider>\""
    "AWSLC_CRYPTO_LIBRARY_FILE=\"$<TARGET_FILE:crypto>\""
    "AWSLC_PROVIDER_CONFIG_FILE=\"${CMAKE_CURRENT_SOURCE_DIR}/test/provider.cnf\"")
  if(FIPS)
    target_compile_definitions(awslc_provider_test PRIVATE AWSLC_FIPS)
  endif()

  # Both test binaries run straight out of the build tree, so they carry the
  # paths to the OpenSSL they link and to the build's own shared libraries.
  # Without this the suite needs LD_LIBRARY_PATH set by hand, and a missing
  # rpath shows up as a provider that will not load, which reads like a code
  # fault rather than a build one.
  set_target_properties(awslc_provider_test PROPERTIES
    BUILD_RPATH "${CMAKE_BINARY_DIR}")

  # awslc_provider_backend_test links AWS-LC and no OpenSSL. It covers the
  # guarantees the back side adds on top of AWS-LC that the EVP API above cannot
  # reach, but that a consumer calling a dispatch slot directly can.
  #
  # It links the backend objects and crypto rather than the module, so it proves
  # the source and leaves proving the shipped artifact to
  # awslc_provider_linkage_test.
  add_executable(awslc_provider_backend_test
    test/test_main.cc
    test/backend/errors_test.cc
    test/backend/operations/ciphers/ciphers_test.cc
    test/backend/operations/digests/sha2_test.cc
    test/backend/operations/keymgmt/rsa_test.cc
    test/backend/operations/macs/hmac_test.cc
    test/backend/utils_test.cc
    $<TARGET_OBJECTS:awslc_provider_back>)

  target_include_directories(awslc_provider_backend_test PRIVATE
    "${CMAKE_CURRENT_SOURCE_DIR}")
  target_link_libraries(awslc_provider_backend_test boringssl_gtest crypto)

  set_target_properties(awslc_provider_backend_test PROPERTIES
    BUILD_RPATH "${CMAKE_BINARY_DIR}")

  # Attached to all_tests so `ninja all_tests` builds them. They are deliberately
  # not listed in util/all_tests.json: that file is static and its runner does not
  # skip absent binaries, so an entry there would break `ninja run_tests` for every
  # build that does not set BUILD_AWSLC_PROVIDER, which is the default. Their
  # runner is tests/ci/run_aws_lc_provider_tests.sh, which builds this
  # configuration and invokes both binaries directly.
  add_dependencies(all_tests awslc_provider_test awslc_provider_backend_test)
endif()
