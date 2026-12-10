package com.example.nativeinterop.biometric;

import android.os.Build;
import android.security.keystore.KeyInfo;
import android.security.keystore.KeyProperties;

import java.security.GeneralSecurityException;
import java.security.Key;
import java.security.KeyFactory;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.AlgorithmParameters;
import java.security.cert.Certificate;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;

import java.util.Arrays;
import java.util.regex.Pattern;

final class NativeKeyPolicy {

    private static final String PROVIDER =
        "AndroidKeyStore";

    private static final String ALGORITHM =
        "EC";

    private static final String SIGNATURE_ALGORITHM =
        "SHA256withECDSA";

    private static final Pattern ALIAS_PATTERN =
        Pattern.compile(
            "biometric_protected_probe_[0-9a-f]{48}"
        );

    private NativeKeyPolicy() {}

    static boolean validAlias(String alias) {

        return alias != null
            && ALIAS_PATTERN.matcher(alias).matches();
    }

    static final class PolicyException
        extends GeneralSecurityException {

        private static final long serialVersionUID = 1L;

        PolicyException(String code) {
            super(code);
        }
    }

    private static void require(
        boolean condition,
        String code
    ) throws PolicyException {

        if (!condition) {
            throw new PolicyException(code);
        }
    }

    static void validateProperties(
        boolean generated,
        boolean nonExportable,
        boolean ecAlgorithm,
        int keySize,
        int purposes,
        String[] digests,
        boolean authenticationRequired,
        int authenticationType,
        int authenticationDuration,
        boolean enrollmentInvalidation,
        boolean userPresenceRequired,
        boolean userConfirmationRequired,
        boolean validCurve
    ) throws PolicyException {

        require(generated, "KEY_ORIGIN_INVALID");

        require(
            nonExportable,
            "KEY_EXPORTABLE"
        );

        require(
            ecAlgorithm,
            "KEY_ALGORITHM_INVALID"
        );

        require(
            keySize == 256,
            "KEY_SIZE_INVALID"
        );

        int allowedPurposes =
            KeyProperties.PURPOSE_SIGN
            | KeyProperties.PURPOSE_VERIFY;

        require(
            (purposes & KeyProperties.PURPOSE_SIGN) != 0
                && (purposes & ~allowedPurposes) == 0,
            "KEY_PURPOSE_INVALID"
        );

        require(
            digests != null
                && digests.length == 1
                && KeyProperties.DIGEST_SHA256.equals(
                    digests[0]
                ),
            "KEY_DIGEST_INVALID"
        );

        require(
            authenticationRequired,
            "KEY_AUTHENTICATION_REQUIRED"
        );

        require(
            authenticationType
                == KeyProperties.AUTH_BIOMETRIC_STRONG,
            "KEY_AUTHENTICATION_TYPE_INVALID"
        );

        // Accept the per-operation representations -1 and 0.
        // Android API 33 KeyInfo returned 0 for keys generated
        // using setUserAuthenticationParameters(0, BIOMETRIC_STRONG).
        // Positive authentication windows remain forbidden.
        // Strong biometric authentication and enrollment
        // invalidation are independently required.
        require(
            authenticationDuration == -1
                || authenticationDuration == 0,
            "KEY_AUTHENTICATION_DURATION_INVALID"
        );

        require(
            enrollmentInvalidation,
            "KEY_ENROLLMENT_INVALIDATION_REQUIRED"
        );

        require(
            !userPresenceRequired,
            "KEY_USER_PRESENCE_UNSUPPORTED"
        );

        require(
            !userConfirmationRequired,
            "KEY_USER_CONFIRMATION_UNSUPPORTED"
        );

        require(
            validCurve,
            "KEY_CURVE_INVALID"
        );
    }

    static boolean isP256(
        ECParameterSpec actual
    ) throws GeneralSecurityException {

        if (actual == null) {
            return false;
        }

        AlgorithmParameters parameters =
            AlgorithmParameters.getInstance("EC");

        parameters.init(
            new ECGenParameterSpec("secp256r1")
        );

        ECParameterSpec expected =
            parameters.getParameterSpec(
                ECParameterSpec.class
            );

        return expected.getCurve().equals(
                actual.getCurve()
            )
            && expected.getGenerator().equals(
                actual.getGenerator()
            )
            && expected.getOrder().equals(
                actual.getOrder()
            )
            && expected.getCofactor()
                == actual.getCofactor();
    }

    static Signature initializeSignature(
        String alias
    ) throws GeneralSecurityException {

        require(
            Build.VERSION.SDK_INT >= 30,
            "ANDROID_VERSION_UNSUPPORTED"
        );

        require(
            validAlias(alias),
            "INVALID_KEY_ALIAS"
        );

        try {

            KeyStore store =
                KeyStore.getInstance(PROVIDER);

            store.load(null);

            require(
                store.containsAlias(alias),
                "KEY_NOT_FOUND"
            );

            require(
                store.isKeyEntry(alias),
                "KEY_ENTRY_INVALID"
            );

            Key key = store.getKey(alias, null);

            require(
                key instanceof PrivateKey,
                "PRIVATE_KEY_REQUIRED"
            );

            PrivateKey privateKey = (PrivateKey) key;

            require(
                ALGORITHM.equals(privateKey.getAlgorithm()),
                "KEY_ALGORITHM_INVALID"
            );

            byte[] encoded = privateKey.getEncoded();

            if (encoded != null) {

                Arrays.fill(encoded, (byte) 0);

                throw new PolicyException(
                    "KEY_EXPORTABLE"
                );
            }

            KeyFactory factory =
                KeyFactory.getInstance(
                    ALGORITHM,
                    PROVIDER
                );

            KeyInfo info = factory.getKeySpec(
                privateKey,
                KeyInfo.class
            );

            require(
                info != null,
                "KEY_INFORMATION_UNAVAILABLE"
            );

            require(
                alias.equals(info.getKeystoreAlias()),
                "KEY_ALIAS_MISMATCH"
            );

            Certificate certificate =
                store.getCertificate(alias);

            require(
                certificate != null,
                "KEY_CERTIFICATE_MISSING"
            );

            require(
                certificate.getPublicKey()
                    instanceof ECPublicKey,
                "PUBLIC_KEY_ALGORITHM_INVALID"
            );

            ECPublicKey publicKey =
                (ECPublicKey) certificate.getPublicKey();

            validateProperties(
                info.getOrigin()
                    == KeyProperties.ORIGIN_GENERATED,
                true,
                ALGORITHM.equals(privateKey.getAlgorithm()),
                info.getKeySize(),
                info.getPurposes(),
                info.getDigests(),
                info.isUserAuthenticationRequired(),
                info.getUserAuthenticationType(),
                info.getUserAuthenticationValidityDurationSeconds(),
                info.isInvalidatedByBiometricEnrollment(),
                info.isTrustedUserPresenceRequired(),
                info.isUserConfirmationRequired(),
                isP256(publicKey.getParams())
            );

            Signature signature =
                Signature.getInstance(
                    SIGNATURE_ALGORITHM
                );

            signature.initSign(privateKey);

            return signature;

        } catch (PolicyException error) {

            throw error;

        } catch (
            android.security.keystore
                .KeyPermanentlyInvalidatedException error
        ) {

            throw new PolicyException(
                "KEY_PERMANENTLY_INVALIDATED"
            );

        } catch (Exception error) {

            // Do not expose aliases, provider internals,
            // exception messages or private key information.
            throw new PolicyException(
                "KEY_INITIALIZATION_FAILED"
            );
        }
    }
}
