#ifndef QUIREWISE_CRYPTO_H
#define QUIREWISE_CRYPTO_H

#include "quirewise/types/status.h"

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ABI version 1.0.0, encoded as 0x00010000. */
uint32_t qwcrypto_abi_version(void);

/* Clear sensitive bytes through a volatile store. NULL is accepted only for size 0. */
void qwcrypto_secure_zero(void *memory, size_t size);

/* Digest bytes with MD5. A NULL data pointer is accepted only for size 0. */
QwStatus qwcrypto_md5_digest(const void *data, size_t size,
                                    uint8_t digest[16]);

/* RIPEMD-128 one-shot digest (ISO/IEC 10118-3), used by MDict key blocks. */
QwStatus qwcrypto_ripemd128(const uint8_t *data, size_t size,
                                   uint8_t digest[16]);

/* SHA-2 one-shot digests (FIPS 180-4). NULL data is accepted only for size 0. */
QwStatus qwcrypto_sha256(const uint8_t *data, size_t size,
                                uint8_t out[32]);
/*! Compute SHA-384 of a byte range into out[48]. */
QwStatus qwcrypto_sha384(const uint8_t *data, size_t size,
                                uint8_t out[48]);
/*! Compute SHA-512 of a byte range into out[64]. */
QwStatus qwcrypto_sha512(const uint8_t *data, size_t size,
                                uint8_t out[64]);

/* Encrypt or decrypt AES-128/AES-256 ECB data in place. Size must be block
 * aligned. */
QwStatus qwcrypto_aes128_ecb_encrypt(const uint8_t key[16],
                                            uint8_t *data, size_t size);
/*! Decrypt AES-128 ECB data in place; size must be a multiple of 16. */
QwStatus qwcrypto_aes128_ecb_decrypt(const uint8_t key[16],
                                            uint8_t *data, size_t size);
/*! Decrypt AES-256 ECB data in place; size must be a multiple of 16. */
QwStatus qwcrypto_aes256_ecb_decrypt(const uint8_t key[32],
                                            uint8_t *data, size_t size);

/* Decrypt 8-byte blocks with the 128-bit-key TEA variant used by QMC. */
QwStatus qwcrypto_tea64_ecb_decrypt(const uint8_t key[16],
                                            uint8_t *data, size_t size);

/* Standard Blowfish ECB, in place. Key size is 4..56 bytes; data is block aligned. */
QwStatus qwcrypto_blowfish_ecb_decrypt(const uint8_t *key,
                                               size_t key_size,
                                               uint8_t *data, size_t size);

/*
 * Generate the legacy Founder CEB RC4-like keystream. The key bytes are ORed
 * with 0xAA during setup, matching the container's variant.
 */
QwStatus qwcrypto_founder_ceb_keystream(const uint8_t *key,
                                                size_t key_size,
                                                uint8_t *stream,
                                                size_t stream_size);

/*
 * Compute ciphertext^exponent mod modulus on fixed-width, 512-bit,
 * little-endian byte strings. Output is unchanged on failure.
 */
QwStatus qwcrypto_rsa_mod_exp_512_le(
    const uint8_t ciphertext[64],
    const uint8_t exponent[64],
    const uint8_t modulus[64],
    uint8_t output[64]);

/*
 * Decrypt an in-place 3DES CFB64 buffer, or apply 3DES OFB64. The key is
 * three consecutive DES keys and the IV is an 8-byte DES block. Empty input
 * is a successful no-op when key and IV are valid.
 */
QwStatus qwcrypto_3des_cfb64_decrypt(
    const uint8_t key[24],
    const uint8_t iv[8],
    uint8_t *data,
    size_t size);
/*! Encrypt or decrypt with 3DES-OFB64 in place. */
QwStatus qwcrypto_3des_ofb64_crypt(
    const uint8_t key[24],
    const uint8_t iv[8],
    uint8_t *data,
    size_t size);

#ifdef __cplusplus
}
#endif

#endif
