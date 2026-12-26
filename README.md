# Quirewise Crypto

First-party hash, cipher and RSA primitives used by the legacy document
containers: MD5, RIPEMD-128, SHA-256/384/512, AES-128/256 (ECB), Blowfish, TEA,
3DES CFB/OFB, and the 512-bit RSA modular exponentiation helper.

Extracted from `quirewise-base`; depends only on
[`quirewise-types`](https://github.com/Quirewise/quirewise-types) for
`QwStatus`.

## API

```c
#include "quirewise/crypto/crypto.h"

uint8_t digest[32];
if (qwcrypto_sha256(data, size, digest) != QW_STATUS_OK) { /* invalid args */ }
qwcrypto_secure_zero(digest, sizeof(digest));
```

All fallible functions return `QwStatus`; `QW_STATUS_OK` is 0.

## Build

```sh
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release \
  -DQUIREWISE_TYPES_SOURCE_DIR=../quirewise-types
cmake --build build
ctest --test-dir build --output-on-failure
```

## Tests

`quirewise_crypto_test` exercises every digest, cipher and the RSA primitive
against the vectors that shipped with the host package.

## Scope

Legacy-container compatibility, not a general-purpose crypto library:
ECB modes, no AEAD, no key derivation, no constant-time hardening claims
beyond `qwcrypto_secure_zero`. Do not use it for new protocols.

## Licence

Apache-2.0. See [LICENSE](LICENSE).
