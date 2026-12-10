package com.example.nativeinterop.biometric;

import java.math.BigInteger;
import java.util.Arrays;

final class EcdsaDerValidator {

    private static final BigInteger ORDER =
        new BigInteger(
            "FFFFFFFF00000000FFFFFFFFFFFFFFFF"
            + "BCE6FAADA7179E84F3B9CAC2FC632551",
            16
        );

    private EcdsaDerValidator() {}

    static boolean isValid(byte[] der) {

        if (der == null
                || der.length < 8
                || der.length > 72) {

            return false;
        }

        if ((der[0] & 0xff) != 0x30
                || (der[1] & 0xff) != der.length - 2) {

            return false;
        }

        int offset = readScalar(der, 2);

        if (offset < 0) {
            return false;
        }

        return readScalar(der, offset) == der.length;
    }

    private static int readScalar(
        byte[] der,
        int offset
    ) {

        if (offset < 0
                || offset > der.length - 2
                || (der[offset] & 0xff) != 0x02) {

            return -1;
        }

        int length = der[offset + 1] & 0xff;

        int start = offset + 2;

        if (length < 1
                || length > 33
                || length > der.length - start) {

            return -1;
        }

        int first = der[start] & 0xff;

        // Negative ASN.1 INTEGER.
        if ((first & 0x80) != 0) {
            return -1;
        }

        // Redundant leading zero.
        if (length > 1
                && first == 0
                && (der[start + 1] & 0x80) == 0) {

            return -1;
        }

        byte[] scalar = Arrays.copyOfRange(
            der,
            start,
            start + length
        );

        try {

            BigInteger value =
                new BigInteger(1, scalar);

            if (value.signum() <= 0
                    || value.compareTo(ORDER) >= 0) {

                return -1;
            }

            return start + length;

        } finally {

            Arrays.fill(scalar, (byte) 0);
        }
    }
}
