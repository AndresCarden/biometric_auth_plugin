package com.example.nativeinterop.biometric;

import android.app.Activity;
import android.app.Application;
import android.hardware.biometrics.BiometricManager;
import android.hardware.biometrics.BiometricPrompt;
import android.os.Build;
import android.os.Bundle;
import android.os.CancellationSignal;
import android.os.Handler;
import android.os.Looper;
import android.os.SystemClock;

import java.security.Signature;
import java.util.Arrays;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;

public final class BiometricPromptAdapter {

    public interface Callback {

        void onSuccess(byte[] signature);

        void onError(String code, int nativeCode);

    }

    private static final long TIMEOUT_MS = 60000L;

    private static final int MAX_FAILED_ATTEMPTS = 3;

    private static final Handler MAIN =
        new Handler(Looper.getMainLooper());

    // Accessed exclusively on the Android main thread.
    private static Operation active;

    // Accessed exclusively on the main thread.
    // A timed-out worker must drain before another
    // cryptographic operation can be accepted.
    private static boolean workerBusy;

    private static final ExecutorService SIGNATURE_WORKER =
        Executors.newSingleThreadExecutor(runnable -> {
            Thread thread = new Thread(
                runnable,
                "biometric-signature-worker"
            );
            thread.setDaemon(true);
            return thread;
        });

    private BiometricPromptAdapter() {}

    public static int canAuthenticate(Activity activity) {

        if (Build.VERSION.SDK_INT < 30 || activity == null) {
            return -1;
        }

        BiometricManager manager =
            activity.getSystemService(BiometricManager.class);

        if (manager == null) {
            return -1;
        }

        return manager.canAuthenticate(
            BiometricManager.Authenticators.BIOMETRIC_STRONG
        );
    }

    public static void authenticateAndSign(
        Activity activity,
        Signature signature,
        byte[] challenge,
        Callback callback
    ) {

        if (callback == null) {
            throw new IllegalArgumentException(
                "Callback is required"
            );
        }

        if (
            challenge == null ||
            challenge.length < 32 ||
            challenge.length > 512
        ) {
            MAIN.post(() ->
                callback.onError("INVALID_CHALLENGE", -1)
            );
            return;
        }

        final byte[] payload = challenge.clone();

        final long deadline =
            SystemClock.elapsedRealtime() + TIMEOUT_MS;

        MAIN.post(() -> {

            if (active != null || workerBusy) {

                Arrays.fill(payload, (byte) 0);

                callback.onError("BIOMETRIC_BUSY", -1);

                return;
            }

            if (
                Build.VERSION.SDK_INT < 30 ||
                activity == null ||
                activity.isFinishing() ||
                activity.isDestroyed() ||
                !activity.hasWindowFocus()
            ) {

                Arrays.fill(payload, (byte) 0);

                callback.onError(
                    "ACTIVITY_UNAVAILABLE",
                    -1
                );

                return;
            }

            if (signature == null) {

                Arrays.fill(payload, (byte) 0);

                callback.onError(
                    "INVALID_SIGNATURE_OPERATION",
                    -1
                );

                return;
            }

            if (
                SystemClock.elapsedRealtime() >= deadline
            ) {

                Arrays.fill(payload, (byte) 0);

                callback.onError(
                    "BIOMETRIC_TIMEOUT",
                    -1
                );

                return;
            }

            final int capability;

            try {

                capability = canAuthenticate(activity);

            } catch (RuntimeException error) {

                Arrays.fill(payload, (byte) 0);

                callback.onError(
                    "BIOMETRIC_UNAVAILABLE",
                    -1
                );

                return;
            }

            if (
                capability !=
                BiometricManager.BIOMETRIC_SUCCESS
            ) {

                Arrays.fill(payload, (byte) 0);

                callback.onError(
                    "BIOMETRIC_UNAVAILABLE",
                    capability
                );

                return;
            }

            Operation operation = new Operation(
                activity,
                signature,
                payload,
                callback,
                deadline
            );

            active = operation;

            operation.start();

        });
    }

    public static void cancel() {

        MAIN.post(() -> {

            Operation operation = active;

            if (operation != null) {

                operation.fail(
                    "BIOMETRIC_CANCELLED",
                    -1
                );
            }

        });
    }

    private static final class Operation
        extends BiometricPrompt.AuthenticationCallback
        implements Application.ActivityLifecycleCallbacks {

        private final Activity activity;

        private final Signature signature;

        private final byte[] challenge;

        private final Callback callback;

        private final long deadline;

        private final CancellationSignal cancellation =
            new CancellationSignal();

        private final Runnable timeout =
            () -> fail("BIOMETRIC_TIMEOUT", -1);

        private boolean finished;

        private boolean signing;

        private boolean lifecycleRegistered;

        private int failedAttempts;

        private Operation(
            Activity activity,
            Signature signature,
            byte[] challenge,
            Callback callback,
            long deadline
        ) {

            this.activity = activity;

            this.signature = signature;

            this.challenge = challenge;

            this.callback = callback;

            this.deadline = deadline;
        }

        private boolean isCurrent() {

            return !finished && active == this;
        }

        private void start() {

            try {

                activity.getApplication()
                    .registerActivityLifecycleCallbacks(this);

                lifecycleRegistered = true;

                long remaining =
                    deadline - SystemClock.elapsedRealtime();

                if (remaining <= 0) {

                    fail("BIOMETRIC_TIMEOUT", -1);

                    return;
                }

                MAIN.postDelayed(timeout, remaining);

                BiometricPrompt prompt =
                    new BiometricPrompt.Builder(activity)

                    .setTitle("Biometric verification")

                    .setSubtitle(
                        "Authorize the experimental signature"
                    )

                    .setAllowedAuthenticators(
                        BiometricManager.Authenticators
                            .BIOMETRIC_STRONG
                    )

                    .setConfirmationRequired(true)

                    .setNegativeButton(
                        "Cancel",
                        activity.getMainExecutor(),
                        (dialog, which) ->
                            fail("BIOMETRIC_CANCELLED", -1)
                    )

                    .build();

                prompt.authenticate(

                    new BiometricPrompt.CryptoObject(
                        signature
                    ),

                    cancellation,

                    activity.getMainExecutor(),

                    this
                );

            } catch (RuntimeException error) {

                fail("BIOMETRIC_START_FAILED", -1);
            }
        }

        @Override
        public void onAuthenticationSucceeded(
            BiometricPrompt.AuthenticationResult result
        ) {

            if (!isCurrent()) {
                return;
            }

            if (
                SystemClock.elapsedRealtime() >= deadline
            ) {

                fail("BIOMETRIC_TIMEOUT", -1);

                return;
            }

            if (
                activity.isFinishing() ||
                activity.isDestroyed()
            ) {

                fail("BIOMETRIC_INTERRUPTED", -1);

                return;
            }

            if (
                result == null ||
                result.getAuthenticationType() !=
                    BiometricPrompt
                        .AUTHENTICATION_RESULT_TYPE_BIOMETRIC
            ) {

                fail("INVALID_AUTHENTICATION_TYPE", -1);

                return;
            }

            BiometricPrompt.CryptoObject crypto =
                result.getCryptoObject();

            if (
                crypto == null ||
                crypto.getSignature() != signature
            ) {

                fail("INVALID_CRYPTO_OBJECT", -1);

                return;
            }

            if (signing) {
                return;
            }

            signing = true;
            workerBusy = true;

            // Independent ownership prevents terminal cleanup
            // from clearing bytes while the worker reads them.
            final byte[] workerChallenge = challenge.clone();

            try {
                SIGNATURE_WORKER.execute(() -> {
                    byte[] output = null;

                    try {
                        if (
                            SystemClock.elapsedRealtime()
                                < deadline
                        ) {
                            signature.update(workerChallenge);
                            output = signature.sign();
                        }
                    } catch (Exception error) {
                        // Never expose native exception details.
                    } finally {
                        Arrays.fill(
                            workerChallenge,
                            (byte) 0
                        );
                    }

                    final byte[] signed = output;

                    boolean posted = MAIN.post(() ->
                        completeSignature(signed)
                    );

                    if (!posted && signed != null) {
                        Arrays.fill(signed, (byte) 0);
                    }
                });
            } catch (RejectedExecutionException error) {
                workerBusy = false;

                Arrays.fill(
                    workerChallenge,
                    (byte) 0
                );

                fail("SIGNATURE_FAILED", -1);
            }
        }

        private void completeSignature(byte[] signed) {
            workerBusy = false;

            if (!isCurrent()) {
                if (signed != null) {
                    Arrays.fill(signed, (byte) 0);
                }

                return;
            }

            if (
                SystemClock.elapsedRealtime() >= deadline
            ) {
                if (signed != null) {
                    Arrays.fill(signed, (byte) 0);
                }

                fail("BIOMETRIC_TIMEOUT", -1);
                return;
            }

            if (
                activity.isFinishing() ||
                activity.isDestroyed()
            ) {
                if (signed != null) {
                    Arrays.fill(signed, (byte) 0);
                }

                fail("BIOMETRIC_INTERRUPTED", -1);
                return;
            }

            if (signed == null || signed.length == 0) {
                fail("SIGNATURE_FAILED", -1);
                return;
            }

            if (finish(false)) {
                callback.onSuccess(signed);
            } else {
                Arrays.fill(signed, (byte) 0);
            }
        }

        @Override
        public void onAuthenticationFailed() {

            if (!isCurrent() || signing) {
                return;
            }

            failedAttempts++;

            if (
                failedAttempts >= MAX_FAILED_ATTEMPTS
            ) {

                fail("BIOMETRIC_REJECTED", -1);
            }
        }

        @Override
        public void onAuthenticationError(
            int errorCode,
            CharSequence errorMessage
        ) {

            if (!isCurrent()) {
                return;
            }

            if (signing) {
                return;
            }

            switch (errorCode) {

                case BiometricPrompt.BIOMETRIC_ERROR_CANCELED:

                case BiometricPrompt.BIOMETRIC_ERROR_USER_CANCELED:

                    fail(
                        "BIOMETRIC_CANCELLED",
                        errorCode
                    );

                    break;

                case BiometricPrompt.BIOMETRIC_ERROR_TIMEOUT:

                    fail(
                        "BIOMETRIC_TIMEOUT",
                        errorCode
                    );

                    break;

                case BiometricPrompt.BIOMETRIC_ERROR_LOCKOUT:

                case BiometricPrompt.BIOMETRIC_ERROR_LOCKOUT_PERMANENT:

                    fail(
                        "BIOMETRIC_LOCKOUT",
                        errorCode
                    );

                    break;

                default:

                    fail(
                        "BIOMETRIC_ERROR",
                        errorCode
                    );
            }
        }

        private void fail(
            String code,
            int nativeCode
        ) {

            if (finish(true)) {

                callback.onError(
                    code,
                    nativeCode
                );
            }
        }

        private boolean finish(
            boolean cancelNative
        ) {

            if (!isCurrent()) {
                return false;
            }

            finished = true;

            MAIN.removeCallbacks(timeout);

            try {
                if (lifecycleRegistered) {
                    activity.getApplication()
                        .unregisterActivityLifecycleCallbacks(
                            this
                        );
                }
            } catch (RuntimeException cleanupError) {
                android.util.Log.w(
                    "BiometricPromptAdapter",
                    "Lifecycle cleanup failed"
                );
            } finally {
                lifecycleRegistered = false;

                Arrays.fill(challenge, (byte) 0);

                active = null;
            }

            if (cancelNative) {
                try {
                    cancellation.cancel();
                } catch (RuntimeException cleanupError) {
                    android.util.Log.w(
                        "BiometricPromptAdapter",
                        "Native cancellation cleanup failed"
                    );
                }
            }

            return true;
        }

        @Override
        public void onActivityStopped(Activity value) {

            if (value == activity) {

                fail("BIOMETRIC_INTERRUPTED", -1);
            }
        }

        @Override
        public void onActivityDestroyed(Activity value) {

            if (value == activity) {

                fail("BIOMETRIC_INTERRUPTED", -1);
            }
        }

        @Override
        public void onActivityCreated(
            Activity value,
            Bundle state
        ) {}

        @Override
        public void onActivityStarted(Activity value) {}

        @Override
        public void onActivityResumed(Activity value) {}

        @Override
        public void onActivityPaused(Activity value) {}

        @Override
        public void onActivitySaveInstanceState(
            Activity value,
            Bundle state
        ) {}
    }
}
