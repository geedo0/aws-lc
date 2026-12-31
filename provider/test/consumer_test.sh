#!/usr/bin/env bash
# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0 OR ISC

# Drive the openssl CLI the way a consumer would, with the provider preferred by
# provider.cnf, and show that awslc did the work.
#
# The preference falls back to the default provider without a word, so a
# handshake that completes proves nothing by itself. A check here gives the CLI
# a property query that bars the default provider, which libssl passes to every
# fetch a handshake makes. It then runs again without awslc, where it has to fail
# or the query is not in force.

set -euo pipefail

fail() {
  echo "FAILED: $*" >&2
  exit 1
}

[[ "$#" -eq 2 ]] || fail "usage: $0 <OpenSSL prefix> <directory of awslc.so>"

OPENSSL="$1/bin/openssl"
export OPENSSL_MODULES="$2"
export LD_LIBRARY_PATH="$1/lib64:$1/lib${LD_LIBRARY_PATH:+:${LD_LIBRARY_PATH}}"

DIR="$(mktemp -d)"
SERVER=''
CLIENT=''
stop() {
  [[ -z "${SERVER}${CLIENT}" ]] || kill ${SERVER} ${CLIENT} 2>/dev/null || true
  # Quietly: bash reports the jobs it reaps after a kill.
  wait 2>/dev/null
  SERVER=''
  CLIENT=''
}
trap 'stop; rm -rf "${DIR}"' EXIT

cp "$(dirname "$0")/provider.cnf" "${DIR}/awslc.cnf"
sed -e '/^random = /d' -e '/^awslc = /d' "${DIR}/awslc.cnf" >"${DIR}/control.cnf"

# The default provider stays loaded, because libssl learns the names of the TLS
# groups from it, but this query lets nothing be fetched from it. The base
# provider supplies the key decoders, which awslc does not have.
ONLY_AWSLC=(-provider base -propquery 'provider!=default')

# The CLI as the consumer under test, the same without a fallback, and as an
# ordinary peer. Each replaces the shell it runs in, so that stop reaches it.
# Call them in a pipeline, in the background, or in parentheses.
preferring() { OPENSSL_CONF="${CONFIG}" exec "${OPENSSL}" "$@"; }
requiring() { preferring "$@" "${ONLY_AWSLC[@]}"; }
peer() { OPENSSL_CONF=/dev/null exec "${OPENSSL}" "$@"; }

# await PID PATTERN LOG: whether PATTERN appears in LOG before PID exits, or
# within 10 seconds.
await() {
  local tries
  for ((tries = 0; tries < 500; tries++)); do
    ! grep -q -- "$2" "$3" || return 0
    kill -0 "$1" 2>/dev/null || break
    sleep 0.02
  done
  grep -q -- "$2" "$3"
}

# exchange SERVER CLIENT CERT ARGS...: whether a line sent by CLIENT comes back
# reversed from SERVER. ARGS leave both sides one choice of what is under test,
# so a line that comes back was protected by it.
exchange() {
  local server="$1" client="$2" cert="$3" address result=1
  shift 3
  : >"${DIR}/server.log"
  : >"${DIR}/client.log"
  "${server}" s_server -accept 127.0.0.1:0 -naccept 1 -rev \
    -cert "${DIR}/${cert}.pem" -key "${DIR}/${cert}.key" "$@" \
    >>"${DIR}/server.log" 2>&1 &
  SERVER=$!
  if await "${SERVER}" '^ACCEPT .' "${DIR}/server.log"; then
    address="$(sed -n 's/^ACCEPT //p' "${DIR}/server.log")"
    "${client}" s_client -connect "${address}" -ign_eof \
      -CAfile "${DIR}/${cert}.pem" -verify_return_error "$@" \
      < <(printf 'awslc\nCLOSE\n') >>"${DIR}/client.log" 2>&1 &
    CLIENT=$!
    ! await "${CLIENT}" '^clswa$' "${DIR}/client.log" || result=0
  fi
  stop
  return "${result}"
}

# works WHAT COMMAND...: requires COMMAND to succeed with awslc preferred.
works() {
  local what="$1"
  shift
  CONFIG="${DIR}/awslc.cnf"
  "$@" || {
    cat "${DIR}"/*.log >&2 2>/dev/null
    fail "${what}"
  }
  echo "OK: ${what}"
}

# check WHAT COMMAND...: also requires COMMAND to fail without awslc.
check() {
  local what="$1"
  works "$@"
  shift
  CONFIG="${DIR}/control.cnf"
  ! "$@" || fail "${what}: succeeds without awslc, so it shows nothing"
}

# handshake WHAT CERT ARGS...: each side in turn, with an ordinary peer.
handshake() {
  local what="$1"
  shift
  check "${what}, server" exchange requiring peer "$@"
  check "${what}, client" exchange peer requiring "$@"
}

# libssl keys the MAC of a CBC record through a key type that only the default
# provider has, so these handshakes cannot bar it and do not show who served
# them. The check does: libssl finds the suite's cipher and digest in awslc.
# Preferring awslc, it then uses those or fails, because a fetched algorithm has
# no fallback.
cbc_handshake() {
  local suite="$1"
  check "${suite} is offered by awslc" offered "${suite}"
  works "TLS 1.2 records with $*, server" \
    exchange preferring peer rsa -tls1_2 -cipher "$@"
  works "TLS 1.2 records with $*, client" \
    exchange peer preferring rsa -tls1_2 -cipher "$@"
}

offered() {
  preferring ciphers -s -tls1_2 "${ONLY_AWSLC[@]}" "$1" 2>/dev/null |
    grep -qw -- "$1"
}

# FIPS 180-4's SHA-256 example.
digest() {
  printf 'abc' | requiring dgst -sha256 2>/dev/null | grep -q \
    'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad$'
}

# AWS-LC has no BLAKE2, so this HMAC fails when the preference picks awslc for
# it and works when nothing does.
preferred() {
  ! printf 'abc' | preferring mac -digest BLAKE2B-512 -macopt hexkey:2a HMAC \
    >/dev/null 2>&1
}

# listed KIND PATTERN: whether a line of `openssl list -KIND` matches.
listed() {
  preferring list "-$1" 2>/dev/null | grep -q -- "$2"
}

# An algorithm AWS-LC does not offer still works, from the default provider.
falls_back() {
  listed digest-algorithms '[ ,]SM3[ ,].* @ default$' &&
    ! listed digest-algorithms '[ ,]SM3[ ,].* @ awslc$' &&
    printf 'abc' | preferring dgst -sm3 >/dev/null 2>&1
}

certificate() {
  local name="$1"
  shift
  (peer req -x509 -nodes -days 2 -subj /CN=localhost "$@" \
    -keyout "${DIR}/${name}.key" -out "${DIR}/${name}.pem" 2>/dev/null) ||
    fail "cannot make the ${name} certificate"
}

certificate rsa -newkey rsa:2048
certificate ecdsa -newkey ec -pkeyopt group:P-256
certificate ed25519 -newkey ed25519
certificate ml-dsa-65 -newkey ml-dsa-65

# With no options TLS 1.3 uses a hybrid group, whose key type only the default
# provider has. Without awslc it still works, so the control is a working
# configuration.
works "TLS with no options, server" exchange preferring peer rsa
works "TLS with no options, client" exchange peer preferring rsa
CONFIG="${DIR}/control.cnf"
exchange preferring peer rsa || fail "the control does not work at all"

check "awslc is active" listed providers '^ *awslc$'
check "awslc is preferred" preferred
check "SHA2-256 is attributed to awslc" \
  listed digest-algorithms '[ ,]SHA2-256[ ,].* @ awslc$'
check "SHA-256 known answer" digest
works "SM3 falls back to the default provider" falls_back

for group in secp256r1 secp384r1 secp521r1 brainpoolP256r1tls13 \
  brainpoolP384r1tls13 brainpoolP512r1tls13 x25519 MLKEM512 MLKEM768 \
  MLKEM1024; do
  handshake "TLS 1.3 key exchange with ${group}" rsa -tls1_3 -groups "${group}"
done

for cert in rsa ecdsa ed25519 ml-dsa-65; do
  handshake "TLS 1.3 signature with ${cert}" "${cert}" -tls1_3 -groups secp256r1
done

# The first suite also has the RSA key exchange.
for suite in AES128-GCM-SHA256 ECDHE-RSA-AES256-GCM-SHA384 \
  ECDHE-ECDSA-AES128-CCM ECDHE-ECDSA-AES256-CCM ECDHE-RSA-CHACHA20-POLY1305; do
  cert=rsa
  [[ "${suite}" != *ECDSA* ]] || cert=ecdsa
  handshake "TLS 1.2 records with ${suite}" "${cert}" -tls1_2 -cipher "${suite}"
done

cbc_handshake ECDHE-RSA-AES128-SHA256
cbc_handshake ECDHE-RSA-AES256-SHA384
# MAC then encrypt. For the SHA-1 and SHA-256 suites libssl would prefer the
# default provider's combined ciphers on x86-64.
cbc_handshake ECDHE-RSA-AES256-SHA384 -no_etm
