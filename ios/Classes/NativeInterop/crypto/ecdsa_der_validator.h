#ifndef BIOMETRIC_ECDSA_DER_VALIDATOR_H
#define BIOMETRIC_ECDSA_DER_VALIDATOR_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

bool biometric_ecdsa_der_is_valid(
    const uint8_t *bytes,
    size_t length
);

#endif
