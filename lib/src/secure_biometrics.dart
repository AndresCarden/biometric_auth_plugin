import 'native/native_secure_backend.dart';

import 'dart:convert';

/// Cryptographic operations backed by the operating system.
///
/// Native platform support is required. Private keys are not
/// exposed through this API.
class SecureBiometrics {
  SecureBiometrics._();

  static void _validateKeyId(String keyId) {
    if (keyId.trim().isEmpty) {
      throw ArgumentError('A non-empty key identifier is required.');
    }
  }

  static void _validateChallenge(String challenge) {
    if (challenge.length > 684) {
      throw ArgumentError('Challenge too large.');
    }

    List<int> bytes;

    try {
      bytes = base64Decode(challenge);
    } on FormatException {
      throw ArgumentError('The challenge must be valid Base64.');
    }

    if (base64Encode(bytes) != challenge ||
        bytes.length < 32 ||
        bytes.length > 512) {
      throw ArgumentError(
        'The challenge must be canonical Base64 '
        'containing between 32 and 512 bytes.',
      );
    }
  }

  /// Creates a biometric-protected private key.
  static Future<void> createProtectedKey(String keyId) async {
    _validateKeyId(keyId);
    await NativeSecureBackend.createProtectedKey(keyId);
  }

  /// Returns the public key encoded as Base64.
  static Future<String> getPublicKey(String keyId) async {
    _validateKeyId(keyId);
    return NativeSecureBackend.getPublicKey(keyId);
  }

  /// Signs a canonical Base64 challenge using a protected key.
  static Future<String> signChallenge({
    required String keyId,
    required String challenge,
  }) async {
    _validateKeyId(keyId);
    _validateChallenge(challenge);
    return NativeSecureBackend.signChallenge(
      keyId: keyId,
      challenge: challenge,
    );
  }

  /// Deletes the protected key.
  ///
  /// The native implementation must confirm successful deletion,
  /// including the case where the key does not exist.
  static Future<void> deleteProtectedKey(String keyId) async {
    _validateKeyId(keyId);
    await NativeSecureBackend.deleteProtectedKey(keyId);
  }

  /// Opens the platform-specific biometric settings.

  static Future<void> openBiometricEnrollment() async {
    await NativeSecureBackend.openBiometricEnrollment();
  }
}
