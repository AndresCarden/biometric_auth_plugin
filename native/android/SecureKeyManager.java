package com.example.nativeinterop.biometric;

import android.os.Build;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;

import java.security.KeyStore;
import java.security.KeyPairGenerator;
import java.security.GeneralSecurityException;
import java.security.cert.Certificate;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;

public final class SecureKeyManager {

    private static final String PROVIDER =
        "AndroidKeyStore";

    private SecureKeyManager() {}

    private static GeneralSecurityException failure(
        String code
    ) {
        return new GeneralSecurityException(code);
    }

    private static void validate(String alias)
        throws GeneralSecurityException {

        if (Build.VERSION.SDK_INT < 30) {
            throw failure("ANDROID_VERSION_UNSUPPORTED");
        }

        if (!NativeKeyPolicy.validAlias(alias)) {
            throw failure("INVALID_KEY_ALIAS");
        }
    }

    private static KeyStore openStore()
        throws Exception {

        KeyStore store =
            KeyStore.getInstance(PROVIDER);

        store.load(null);

        return store;
    }

    public static synchronized boolean exists(
        String alias
    ) throws GeneralSecurityException {
        requireOperationThread();

        validate(alias);

        try {
            return openStore().containsAlias(alias);
        } catch (Exception error) {
            throw failure("KEY_STATUS_UNAVAILABLE");
        }
    }

    private static byte[] readPublicKey(
        KeyStore store,
        String alias
    ) throws Exception {

        NativeKeyPolicy.initializeSignature(alias);

        Certificate certificate =
            store.getCertificate(alias);

        if (certificate == null ||
            !(certificate.getPublicKey()
                instanceof ECPublicKey)) {

            throw failure("PUBLIC_KEY_UNAVAILABLE");
        }

        ECPublicKey key =
            (ECPublicKey) certificate.getPublicKey();

        if (!NativeKeyPolicy.isP256(key.getParams())) {
            throw failure("KEY_CURVE_INVALID");
        }

        byte[] encoded = key.getEncoded();

        if (!"X.509".equals(key.getFormat()) ||
            encoded == null ||
            encoded.length != 91) {

            throw failure("INVALID_PUBLIC_KEY");
        }

        return encoded;
    }

    public static synchronized byte[] getPublicKey(
        String alias
    ) throws GeneralSecurityException {
        requireOperationThread();

        validate(alias);

        if (SecureBiometricController.isBusy()) {
            throw failure("BIOMETRIC_BUSY");
        }

        final KeyStore store;
        final boolean exists;

        try {
            store = openStore();
            exists = store.containsAlias(alias);
        } catch (Exception error) {
            throw failure("PUBLIC_KEY_UNAVAILABLE");
        }

        if (!exists) {
            throw failure("KEY_NOT_FOUND");
        }

        try {
            return readPublicKey(store, alias);
        } catch (Exception error) {
            throw failure("PUBLIC_KEY_UNAVAILABLE");
        }
    }

    public static synchronized byte[] create(
        String alias
    ) throws GeneralSecurityException {
        requireOperationThread();

        validate(alias);

        if (SecureBiometricController.isBusy()) {
            throw failure("BIOMETRIC_BUSY");
        }

        final KeyStore store;

        try {
            store = openStore();

            if (store.containsAlias(alias)) {
                throw failure("KEY_ALREADY_EXISTS");
            }

        } catch (GeneralSecurityException error) {
            throw error;
        } catch (Exception error) {
            throw failure("KEY_STATUS_UNAVAILABLE");
        }

        boolean generated = false;

        try {

            KeyPairGenerator generator =
                KeyPairGenerator.getInstance(
                    "EC",
                    PROVIDER
                );

            KeyGenParameterSpec spec =
                new KeyGenParameterSpec.Builder(
                    alias,
                    KeyProperties.PURPOSE_SIGN |
                    KeyProperties.PURPOSE_VERIFY
                )
                .setAlgorithmParameterSpec(
                    new ECGenParameterSpec("secp256r1")
                )
                .setDigests(KeyProperties.DIGEST_SHA256)
                .setUserAuthenticationRequired(true)
                .setUserAuthenticationParameters(
                    0,
                    KeyProperties.AUTH_BIOMETRIC_STRONG
                )
                .setInvalidatedByBiometricEnrollment(true)
                .build();

            generator.initialize(spec);
            generator.generateKeyPair();

            generated = true;

            return readPublicKey(
                openStore(),
                alias
            );

        } catch (Exception error) {

            try {
                KeyStore current = openStore();

                if (generated) {
                    current.deleteEntry(alias);
                }

                if (openStore().containsAlias(alias)) {
                    throw failure(
                        "KEY_ROLLBACK_NOT_CONFIRMED"
                    );
                }

            } catch (Exception rollbackError) {
                throw failure(
                    "KEY_ROLLBACK_NOT_CONFIRMED"
                );
            }

            throw failure("KEY_CREATION_FAILED");
        }
    }

    public static synchronized boolean delete(
        String alias
    ) throws GeneralSecurityException {
        requireOperationThread();

        validate(alias);

        if (SecureBiometricController.isBusy()) {
            throw failure("BIOMETRIC_BUSY");
        }

        try {

            KeyStore store = openStore();

            if (store.containsAlias(alias)) {
                store.deleteEntry(alias);
            }

            if (openStore().containsAlias(alias)) {
                throw failure(
                    "KEY_DELETION_NOT_CONFIRMED"
                );
            }

            return true;

        } catch (Exception error) {
            throw failure("KEY_DELETION_FAILED");
        }
    }

    public static synchronized boolean openBiometricEnrollment(
        android.app.Activity activity
    ) throws GeneralSecurityException {
        requireOperationThread();

        if (Build.VERSION.SDK_INT < 30) {
            throw failure("ANDROID_VERSION_UNSUPPORTED");
        }

        if (android.os.Looper.myLooper() !=
            android.os.Looper.getMainLooper()) {
            throw failure("MAIN_THREAD_REQUIRED");
        }

        if (activity == null ||
            activity.isFinishing() ||
            activity.isDestroyed()) {
            throw failure("ACTIVITY_UNAVAILABLE");
        }

        if (SecureBiometricController.isBusy()) {
            throw failure("BIOMETRIC_BUSY");
        }

        try {
            android.content.Intent intent =
                new android.content.Intent(
                    android.provider.Settings.ACTION_BIOMETRIC_ENROLL
                );

            intent.putExtra(
                android.provider.Settings.EXTRA_BIOMETRIC_AUTHENTICATORS_ALLOWED,
                android.hardware.biometrics.BiometricManager
                    .Authenticators.BIOMETRIC_STRONG
            );

            activity.startActivity(intent);

            return true;

        } catch (Exception error) {
            throw failure("BIOMETRIC_SETTINGS_FAILED");
        }
    }


    private static void requireOperationThread()
        throws GeneralSecurityException {

        if (android.os.Looper.myLooper() !=
            android.os.Looper.getMainLooper()) {
            throw new GeneralSecurityException(
                "MAIN_THREAD_REQUIRED"
            );
        }
    }

}
