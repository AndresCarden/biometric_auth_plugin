# Secure Biometrics — 0.1.0

## Architecture

The secure biometric API uses native cryptographic
operations through generated JNI and Objective-C FFI
bindings.

The existing legacy API is retained separately.

### Android

- Android Keystore.
- ECDSA P-256 with SHA-256.
- BiometricPrompt CryptoObject authorization.
- Strong biometric authentication.
- Per-operation authentication requirements.
- Enrollment-change invalidation.
- Main-thread operation coordination.

Secure cryptographic operations require Android API 30
or newer.

Hardware-backed Android key storage is not guaranteed
on every supported device.

### iOS

- Apple Security framework.
- LocalAuthentication.
- Secure Enclave protected private keys.
- ECDSA P-256 with SHA-256.
- BiometryCurrentSet access control.
- Native operation reservation.
- Asynchronous native callbacks.

The current minimum iOS deployment target is iOS 15.

The simulator cannot certify Secure Enclave operations.

## Public key and signature formats

Public keys use DER SubjectPublicKeyInfo encoded as
standard Base64.

Signatures use ASN.1 DER ECDSA encoded as standard
Base64.

Challenges must use canonical Base64 and decode to
between 32 and 512 bytes.

## Key identifiers

Application identifiers are mapped to native identifiers
using domain-separated SHA-256.

Existing keys created using other identifier mappings
are not automatically migrated.

Applications must implement explicit migration or
biometric re-enrollment.

## Security responsibilities

Applications must use unpredictable server-generated
challenges, enforce expiration and prevent replay.

The server must verify the signature against the
registered public key and the original challenge.

Local biometric authentication does not replace
server-side authorization.

## Enrollment

Android opens the operating system biometric enrollment
screen.

iOS opens application settings.

Opening settings does not confirm biometric enrollment.

## Validation status

- Dart regression: 900 tests passed before legacy closure.
- Native atomic reservation stress test: 80,000 acquisitions.
- Android release builds: previously passed.
- iOS release builds: previously passed.
- Android physical-device ECDSA verification: 4/4 passed.
- iOS physical-device ECDSA verification: 4/4 passed.
- R8 consumer rules: implemented and inspected.
- Swift Package Manager release integration: previously passed.
- Android Built-in Kotlin release integration: previously passed.
- Six FFI callback symbols: previously verified.

Physical tests were performed on specific Android and iOS
devices. They do not certify every supported device.

The latest iOS authorization hardening requires physical
regression testing.

Historical direct MethodChannel authentication handlers are unsupported. The public platform version API remains available.

Independent package-consumer validation remains pending.

This package is not independently security-certified.

## Protected key lookup contract (0.1.1)

A missing protected key is reported as `KEY_NOT_FOUND`.

This result is distinct from native storage access failures,
invalidated keys and unavailable protected key material.

Consumers must only attempt initial key creation after a confirmed
missing-key result. Other native errors must remain fail-closed.

Android uses the Android Keystore alias existence check.
iOS uses the Security framework item lookup result.

Existing protected keys must not be silently replaced.

### Validation evidence

- Android API 33: missing key, creation, public key retrieval,
  duplicate rejection, original key preservation and deletion.
- Native signing with a foreground Activity.
- Independent OpenSSL ECDSA P-256 SHA-256 verification.
- Negative verification with modified challenge and signature.

iOS native Secure Enclave validation on physical hardware
remains pending.
