#include "ecdsa_der_validator.h"
#include <string.h>

static const uint8_t P256_ORDER[32] = {
    0xff, 0xff, 0xff, 0xff,
    0x00, 0x00, 0x00, 0x00,
    0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff,
    0xbc, 0xe6, 0xfa, 0xad,
    0xa7, 0x17, 0x9e, 0x84,
    0xf3, 0xb9, 0xca, 0xc2,
    0xfc, 0x63, 0x25, 0x51
};

static bool read_scalar(
    const uint8_t *bytes,
    size_t length,
    size_t *offset
) {
    if (*offset > length ||
        length - *offset < 2) {
        return false;
    }

    if (bytes[*offset] != 0x02) {
        return false;
    }

    (*offset)++;

    size_t scalar_length = bytes[*offset];

    (*offset)++;

    if (scalar_length == 0 ||
        scalar_length > 33 ||
        scalar_length > length - *offset) {
        return false;
    }

    const uint8_t *scalar = bytes + *offset;

    *offset += scalar_length;

    if ((scalar[0] & 0x80) != 0) {
        return false;
    }

    if (scalar_length > 1 &&
        scalar[0] == 0x00) {

        if ((scalar[1] & 0x80) == 0) {
            return false;
        }

        scalar++;
        scalar_length--;
    }

    if (scalar_length > 32) {
        return false;
    }

    bool nonzero = false;

    for (size_t index = 0;
         index < scalar_length;
         index++) {

        if (scalar[index] != 0) {
            nonzero = true;
        }
    }

    if (!nonzero) {
        return false;
    }

    if (scalar_length == 32 &&
        memcmp(
            scalar,
            P256_ORDER,
            sizeof(P256_ORDER)
        ) >= 0) {

        return false;
    }

    return true;
}

bool biometric_ecdsa_der_is_valid(
    const uint8_t *bytes,
    size_t length
) {
    if (bytes == NULL ||
        length < 8 ||
        length > 72) {

        return false;
    }

    if (bytes[0] != 0x30 ||
        bytes[1] != length - 2) {

        return false;
    }

    size_t offset = 2;

    if (!read_scalar(
            bytes,
            length,
            &offset
        )) {

        return false;
    }

    if (!read_scalar(
            bytes,
            length,
            &offset
        )) {

        return false;
    }

    return offset == length;
}
