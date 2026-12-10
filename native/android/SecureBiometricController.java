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
import android.util.Log;

import java.security.Signature;
import java.util.Arrays;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.atomic.AtomicBoolean;

public final class SecureBiometricController {

    public interface Callback {

        void onSuccess(long operationId, byte[] signature);

        void onError(
            long operationId,
            String code,
            int nativeCode
        );
    }

    private static final String TAG =
        "SecureBiometricController";

    private static final long TIMEOUT_MS = 60000L;

    private static final int MAX_FAILED_ATTEMPTS = 3;

    private static final Handler MAIN =
        new Handler(Looper.getMainLooper());

    private static final ExecutorService WORKER =
        Executors.newSingleThreadExecutor(task -> {

            Thread thread = new Thread(
                task,
                "secure-biometric-signature"
            );

            thread.setDaemon(true);

            return thread;
        });

    // Initialized lazily on the Android main thread.
    private static OperationStateMachine machine;

    private static Session active;

    // A cleanup failure blocks subsequent operations.
    private static boolean cleanupFault;

    private SecureBiometricController() {}

    private static long now() {

        return SystemClock.elapsedRealtime();
    }

    private static void requireMainThread() {

        if (Looper.myLooper() != Looper.getMainLooper()) {

            throw new IllegalStateException(
                "MAIN_THREAD_REQUIRED"
            );
        }
    }

    private static OperationStateMachine machine() {

        requireMainThread();

        if (machine == null) {

            machine = new OperationStateMachine();
        }

        return machine;
    }

    private static void wipe(byte[] value) {

        if (value != null) {

            Arrays.fill(value, (byte) 0);
        }
    }

    private static boolean activityAlive(Activity activity) {

        return activity != null
            && !activity.isFinishing()
            && !activity.isDestroyed();
    }

    private static void deliverError(
        Callback callback,
        long id,
        String code,
        int nativeCode
    ) {

        try {

            callback.onError(id, code, nativeCode);

        } catch (RuntimeException error) {

            Log.w(TAG, "Error callback delivery failed");
        }
    }

    public static int canAuthenticate(Activity activity) {

        requireMainThread();

        if (Build.VERSION.SDK_INT < 30
                || !activityAlive(activity)) {

            return -1;
        }

        try {

            BiometricManager manager =
                activity.getSystemService(
                    BiometricManager.class
                );

            return manager == null
                ? -1
                : manager.canAuthenticate(
                    BiometricManager.Authenticators
                        .BIOMETRIC_STRONG
                );

        } catch (RuntimeException error) {

            return -1;
        }
    }

    public static long authenticateAndSign(
        Activity activity,
        String alias,
        byte[] challenge,
        Callback callback
    ) {

        requireMainThread();

        if (callback == null) {

            throw new IllegalArgumentException(
                "CALLBACK_REQUIRED"
            );
        }

        if (challenge == null
                || challenge.length < 32
                || challenge.length > 512) {

            deliverError(
                callback, 0, "INVALID_CHALLENGE", -1
            );

            return 0;
        }

        if (!NativeKeyPolicy.validAlias(alias)) {

            deliverError(
                callback, 0, "INVALID_KEY_ALIAS", -1
            );

            return 0;
        }

        if (cleanupFault) {

            deliverError(
                callback, 0, "NATIVE_CLEANUP_FAILED", -1
            );

            return 0;
        }

        if (active != null || machine().busy()) {

            deliverError(
                callback, 0, "BIOMETRIC_BUSY", -1
            );

            return 0;
        }

        if (Build.VERSION.SDK_INT < 30
                || !activityAlive(activity)
                || !activity.hasWindowFocus()) {

            deliverError(
                callback, 0, "ACTIVITY_UNAVAILABLE", -1
            );

            return 0;
        }

        int capability = canAuthenticate(activity);

        if (capability != BiometricManager.BIOMETRIC_SUCCESS) {

            deliverError(
                callback,
                0,
                "BIOMETRIC_UNAVAILABLE",
                capability
            );

            return 0;
        }

        byte[] payload = challenge.clone();

        OperationStateMachine.Operation operation;

        try {

            operation = machine().begin(
                now(),
                TIMEOUT_MS
            );

        } catch (RuntimeException error) {

            wipe(payload);

            deliverError(
                callback, 0, "OPERATION_START_FAILED", -1
            );

            return 0;
        }

        Session session = new Session(
            activity,
            alias,
            payload,
            callback,
            operation
        );

        active = session;

        try {
            session.registerLifecycle();
        } catch (RuntimeException error) {
            session.fail("BIOMETRIC_START_FAILED", -1);
            return operation.id;
        }

        // Start asynchronously so an accepted operation ID
        // can be returned before terminal callback delivery.
        if (!MAIN.post(session::start)) {

            session.fail("BIOMETRIC_START_FAILED", -1);
        }

        return operation.id;
    }

    public static boolean cancel(long operationId) {

        requireMainThread();

        Session session = active;

        if (session == null
                || session.operation.id != operationId) {

            return false;
        }

        if (!machine().cancel(operationId)) {

            return false;
        }

        session.finish(null, "BIOMETRIC_CANCELLED", -1);

        return true;
    }

    public static boolean isBusy() {

        requireMainThread();

        return cleanupFault || active != null || machine().busy();
    }

    private static final class Session
        extends BiometricPrompt.AuthenticationCallback
        implements Application.ActivityLifecycleCallbacks {

        private final Activity activity;

        private final String alias;

        private final byte[] challenge;

        private final Callback callback;

        private final OperationStateMachine.Operation operation;

        private final CancellationSignal cancellation =
            new CancellationSignal();

        private final AtomicBoolean abandoned =
            new AtomicBoolean(false);

        private final Runnable timeout = this::expire;

        private Signature signature;

        private boolean lifecycleRegistered;

        private boolean delivered;

        private int failedAttempts;

        Session(
            Activity activity,
            String alias,
            byte[] challenge,
            Callback callback,
            OperationStateMachine.Operation operation
        ) {

            this.activity = activity;
            this.alias = alias;
            this.challenge = challenge;
            this.callback = callback;
            this.operation = operation;
        }

        private boolean current() {

            return active == this
                && !delivered
                && !operation.terminal();
        }

        private boolean authenticating() {

            return current()
                && operation.state ==
                    OperationStateMachine.State.AUTHENTICATING;
        }

        private void expire() {

            if (!current()) {

                return;
            }

            long time = now();

            if (machine().timeout(operation.id, time)) {

                finish(null, "BIOMETRIC_TIMEOUT", -1);

            } else {

                long remaining =
                    operation.deadline - time;

                if (!MAIN.postDelayed(
                        timeout,
                        Math.max(1L, remaining))) {

                    fail("BIOMETRIC_START_FAILED", -1);
                }
            }
        }

        private void registerLifecycle() {

            requireMainThread();

            if (!current() || lifecycleRegistered) {
                throw new IllegalStateException(
                    "INVALID_LIFECYCLE_REGISTRATION"
                );
            }

            lifecycleRegistered = true;

            activity.getApplication()
                .registerActivityLifecycleCallbacks(this);
        }

        private void start() {

            if (!authenticating()) {

                return;
            }

            if (now() >= operation.deadline) {

                expire();

                return;
            }

            if (!activityAlive(activity)
                    || !activity.hasWindowFocus()) {

                interrupt();

                return;
            }

            try {

                if (!lifecycleRegistered) {
                    fail("BIOMETRIC_START_FAILED", -1);
                    return;
                }

                long remaining =
                    operation.deadline - now();

                if (remaining <= 0) {

                    expire();

                    return;
                }

                if (!MAIN.postDelayed(timeout, remaining)) {

                    fail("BIOMETRIC_START_FAILED", -1);

                    return;
                }

                // Signature is created exclusively from the
                // validated native Android KeyStore alias.
                signature =
                    NativeKeyPolicy.initializeSignature(alias);

                if (signature == null) {

                    fail("KEY_POLICY_REJECTED", -1);

                    return;
                }

                if (now() >= operation.deadline) {

                    expire();

                    return;
                }

                if (!activityAlive(activity)) {

                    interrupt();

                    return;
                }

                BiometricPrompt prompt =
                    new BiometricPrompt.Builder(activity)

                    .setTitle("Biometric verification")

                    .setSubtitle(
                        "Authorize the secure signature"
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
                            SecureBiometricController.cancel(
                                operation.id
                            )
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

            } catch (java.security.GeneralSecurityException error) {

                fail("KEY_POLICY_REJECTED", -1);

            } catch (RuntimeException error) {

                fail("BIOMETRIC_START_FAILED", -1);
            }
        }

        @Override
        public void onAuthenticationSucceeded(
            BiometricPrompt.AuthenticationResult result
        ) {

            if (!authenticating()) {

                return;
            }

            if (now() >= operation.deadline) {

                expire();

                return;
            }

            if (!activityAlive(activity)) {

                interrupt();

                return;
            }

            if (result == null
                    || result.getAuthenticationType() !=
                        BiometricPrompt
                            .AUTHENTICATION_RESULT_TYPE_BIOMETRIC) {

                fail("INVALID_AUTHENTICATION_TYPE", -1);

                return;
            }

            BiometricPrompt.CryptoObject crypto =
                result.getCryptoObject();

            if (crypto == null
                    || crypto.getSignature() != signature) {

                fail("INVALID_CRYPTO_OBJECT", -1);

                return;
            }

            byte[] workerChallenge = challenge.clone();

            if (!machine().authorized(
                    operation.id,
                    now())) {

                wipe(workerChallenge);

                if (operation.state ==
                        OperationStateMachine.State.TIMED_OUT) {

                    finish(null, "BIOMETRIC_TIMEOUT", -1);
                }

                return;
            }

            final Signature workerSignature = signature;

            final long deadline = operation.deadline;

            try {

                WORKER.execute(() -> {

                    byte[] output = null;

                    try {

                        if (!abandoned.get()
                                && now() < deadline) {

                            workerSignature.update(
                                workerChallenge
                            );

                            if (!abandoned.get()
                                    && now() < deadline) {

                                output = workerSignature.sign();
                            }
                        }

                    } catch (Exception error) {

                        // Native exception details are not exposed.

                    } finally {

                        wipe(workerChallenge);

                        final byte[] signed = output;

                        if (!MAIN.post(() ->
                                workerCompleted(signed))) {

                            wipe(signed);

                            Log.e(
                                TAG,
                                "Worker completion delivery failed"
                            );
                        }
                    }
                });

            } catch (RejectedExecutionException error) {

                wipe(workerChallenge);

                workerCompleted(null);
            }
        }

        private void workerCompleted(byte[] signed) {

            requireMainThread();

            if (current() && !activityAlive(activity)) {

                machine().interrupt(operation.id);
            }

            boolean valid =
                EcdsaDerValidator.isValid(signed);

            boolean success = machine().workerCompleted(
                operation.id,
                now(),
                valid
            );

            if (delivered || active != this) {

                wipe(signed);

                return;
            }

            if (success) {

                finish(signed, null, 0);

                return;
            }

            wipe(signed);

            switch (operation.state) {

                case TIMED_OUT:

                    finish(null, "BIOMETRIC_TIMEOUT", -1);

                    break;

                case INTERRUPTED:

                    finish(null, "BIOMETRIC_INTERRUPTED", -1);

                    break;

                case FAILED:

                    finish(null, "SIGNATURE_FAILED", -1);

                    break;

                default:

                    fail("INVALID_OPERATION_STATE", -1);
            }
        }

        @Override
        public void onAuthenticationFailed() {

            if (!authenticating()) {

                return;
            }

            if (now() >= operation.deadline) {

                expire();

                return;
            }

            failedAttempts++;

            if (failedAttempts >= MAX_FAILED_ATTEMPTS) {

                fail("BIOMETRIC_REJECTED", -1);
            }
        }

        @Override
        public void onAuthenticationError(
            int errorCode,
            CharSequence errorMessage
        ) {

            if (!current()) {

                return;
            }

            if (now() >= operation.deadline) {

                expire();

                return;
            }

            switch (errorCode) {

                case BiometricPrompt.BIOMETRIC_ERROR_CANCELED:

                case BiometricPrompt.BIOMETRIC_ERROR_USER_CANCELED:

                    if (machine().cancel(operation.id)) {

                        finish(
                            null,
                            "BIOMETRIC_CANCELLED",
                            errorCode
                        );
                    }

                    break;

                case BiometricPrompt.BIOMETRIC_ERROR_TIMEOUT:

                    fail("BIOMETRIC_TIMEOUT", errorCode);

                    break;

                case BiometricPrompt.BIOMETRIC_ERROR_LOCKOUT:

                case BiometricPrompt.BIOMETRIC_ERROR_LOCKOUT_PERMANENT:

                    fail("BIOMETRIC_LOCKOUT", errorCode);

                    break;

                default:

                    fail("BIOMETRIC_ERROR", errorCode);
            }
        }

        private void fail(String code, int nativeCode) {

            if (machine().fail(operation.id)) {

                finish(null, code, nativeCode);
            }
        }

        private void interrupt() {

            if (machine().interrupt(operation.id)) {

                finish(null, "BIOMETRIC_INTERRUPTED", -1);
            }
        }

        private void finish(
            byte[] signed,
            String errorCode,
            int nativeCode
        ) {

            requireMainThread();

            if (delivered
                    || active != this
                    || !operation.terminal()) {

                wipe(signed);

                return;
            }

            delivered = true;

            abandoned.set(true);

            MAIN.removeCallbacks(timeout);



            boolean cleanupFailed = false;

            try {

                if (lifecycleRegistered) {

                    activity.getApplication()
                        .unregisterActivityLifecycleCallbacks(
                            this
                        );
                }

            } catch (RuntimeException error) {

                cleanupFailed = true;

                Log.w(TAG, "Lifecycle cleanup failed");

            } finally {

                lifecycleRegistered = false;

                wipe(challenge);

                signature = null;
            }

            if (errorCode != null) {

                try {

                    cancellation.cancel();

                } catch (RuntimeException error) {

                    cleanupFailed = true;

                    Log.w(TAG, "Native cancellation failed");
                }
            }

            if (cleanupFailed) {
                cleanupFault = true;
            }

            // Native cleanup has completed.
            // A cleanup fault continues blocking new operations.
            active = null;

            if (cleanupFailed) {

                wipe(signed);

                deliverError(
                    callback,
                    operation.id,
                    "NATIVE_CLEANUP_FAILED",
                    -1
                );

                return;
            }

            if (errorCode != null) {

                wipe(signed);

                deliverError(
                    callback,
                    operation.id,
                    errorCode,
                    nativeCode
                );

                return;
            }

            try {

                callback.onSuccess(operation.id, signed);

                // Ownership transfers to the callback consumer.

            } catch (RuntimeException error) {

                wipe(signed);

                Log.w(TAG, "Success callback delivery failed");
            }
        }

        @Override
        public void onActivityStopped(Activity value) {

            if (value == activity) {

                interrupt();
            }
        }

        @Override
        public void onActivityDestroyed(Activity value) {

            if (value == activity) {

                interrupt();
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
