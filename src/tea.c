#include "quirewise/crypto/crypto.h"

static uint32_t read_u32_be(const uint8_t *data)
{
    return ((uint32_t)data[0] << 24) | ((uint32_t)data[1] << 16) |
           ((uint32_t)data[2] << 8) | (uint32_t)data[3];
}

static void write_u32_be(uint8_t *data, uint32_t value)
{
    data[0] = (uint8_t)(value >> 24);
    data[1] = (uint8_t)(value >> 16);
    data[2] = (uint8_t)(value >> 8);
    data[3] = (uint8_t)value;
}

QwStatus qwcrypto_tea64_ecb_decrypt(const uint8_t key[16],
                                            uint8_t *data, size_t size)
{
    if (!key || (size != 0u && !data) || (size % 8u) != 0u)
        return QW_STATUS_ERR_INVALID_ARGUMENT;

    for (size_t offset = 0; offset < size; offset += 8u) {
        uint32_t v0 = read_u32_be(data + offset);
        uint32_t v1 = read_u32_be(data + offset + 4u);
        uint32_t k[4] = {
            read_u32_be(key), read_u32_be(key + 4u),
            read_u32_be(key + 8u), read_u32_be(key + 12u),
        };
        uint32_t sum = UINT32_C(0x9e3779b9) * 16u;
        for (unsigned round = 0; round < 16u; ++round) {
            v1 -= ((v0 << 4) + k[2]) ^ (v0 + sum) ^ ((v0 >> 5) + k[3]);
            v0 -= ((v1 << 4) + k[0]) ^ (v1 + sum) ^ ((v1 >> 5) + k[1]);
            sum -= UINT32_C(0x9e3779b9);
        }
        write_u32_be(data + offset, v0);
        write_u32_be(data + offset + 4u, v1);
        qwcrypto_secure_zero(k, sizeof(k));
        qwcrypto_secure_zero(&v0, sizeof(v0));
        qwcrypto_secure_zero(&v1, sizeof(v1));
        qwcrypto_secure_zero(&sum, sizeof(sum));
    }
    return QW_STATUS_OK;
}

