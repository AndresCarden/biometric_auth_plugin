import 'package:url_launcher/url_launcher.dart';

import 'native_key_identifier.dart';

import 'dart:convert';
import 'dart:io';

import 'package:flutter/services.dart';
import 'package:jni/jni.dart';
import 'package:objective_c/objective_c.dart';

import 'android/generated/android_secure_key_manager.g.dart';
import 'android/native_secure_controller.dart';
import 'ios/generated/ios_secure_biometrics.g.dart';
import 'ios/native_ios_secure_controller.dart';
import 'native_callback_gate.dart';

final class NativeSecureBackend {
  NativeSecureBackend._();

  static final NativeIosSecureController _ios = NativeIosSecureController();

  static bool _active = false;

  static bool _faulted = false;

  static final RegExp _keyPattern = RegExp(r'^[0-9a-f]{48}$');

  static Never _fail(String code) {
    throw PlatformException(code: code);
  }

  static void _validateKey(String keyId) {
    if (keyId.length != 48 || !_keyPattern.hasMatch(keyId)) {
      throw ArgumentError(
        'A 48-character lowercase hexadecimal '
        'key identifier is required.',
      );
    }
  }

  static String _alias(String keyId) => 'biometric_protected_probe_$keyId';

  static Future<T> _exclusive<T>(
    String failureCode,
    Future<T> Function() operation,
  ) async {
    if (!Platform.isAndroid && !Platform.isIOS) {
      _fail('UNSUPPORTED_PLATFORM');
    }

    if (_faulted) {
      _fail('NATIVE_WRAPPER_FAULT');
    }

    if (_active) {
      _fail('BIOMETRIC_BUSY');
    }

    _active = true;

    try {
      if (Platform.isAndroid) {
        if (NativeSecureController.isBusy) {
          _fail('BIOMETRIC_BUSY');
        }
      } else {
        final state = await _ios.queryBusy();

        if (state.error != null) {
          _faulted = true;
          _fail('NATIVE_STATE_UNAVAILABLE');
        }

        if (state.value) {
          _fail('BIOMETRIC_BUSY');
        }
      }

      return await operation();
    } on PlatformException {
      rethrow;
    } catch (error) {
      if (Platform.isIOS) {
        final description = error.toString();

        const knownErrors = <String>[
          'KEY_NOT_FOUND',
          'PROTECTED_KEY_UNAVAILABLE',
          'KEY_POLICY_REJECTED',
          'KEY_ID_MISMATCH',
          'PUBLIC_KEY_UNAVAILABLE',
          'INVALID_PUBLIC_KEY',
          'PUBLIC_KEY_EXPORT_FAILED',
          'KEY_ALREADY_EXISTS',
          'KEY_STATUS_UNAVAILABLE',
          'KEY_ROLLBACK_NOT_CONFIRMED',
          'KEY_VALIDATION_FAILED',
          'KEY_DELETION_NOT_CONFIRMED',
          'BIOMETRY_UNAVAILABLE',
          'BIOMETRIC_BUSY',
        ];

        for (final code in knownErrors) {
          if (description.contains(code)) {
            throw PlatformException(
              code: code,
              message: 'iOS native operation rejected.',
            );
          }
        }

        final status = RegExp(
          r'(?<!\d)-(?:25300|25293|25308|25299|34018|50)(?!\d)',
        ).firstMatch(description)?.group(0);

        throw PlatformException(
          code: failureCode,
          message: status == null
              ? 'iOS exception: ${error.runtimeType}'
              : 'iOS status: $status',
        );
      }

      if (Platform.isAndroid) {
        final description = error.toString();

        const knownErrors = <String>[
          'MAIN_THREAD_REQUIRED',
          'ENGINE_UNAVAILABLE',
          'INVALID_ACTIVITY_TYPE',
          'KEY_ALREADY_EXISTS',
          'KEY_NOT_FOUND',
          'KEY_UNAVAILABLE',
          'KEY_POLICY_REJECTED',
          'KEY_VALIDATION_FAILED',
          'KEY_ROLLBACK_NOT_CONFIRMED',
          'KEY_ROLLBACK_FAILED',
          'KEY_DELETION_FAILED',
          'KEY_DELETION_NOT_CONFIRMED',
          'INVALID_PUBLIC_KEY',
          'PUBLIC_KEY_UNAVAILABLE',
          'PROTECTED_KEY_UNAVAILABLE',
          'INVALID_ALIAS',
          'BIOMETRIC_BUSY',
          'BIOMETRIC_UNAVAILABLE',
          'BIOMETRY_UNAVAILABLE',
          'BIOMETRIC_NOT_ENROLLED',
          'BIOMETRIC_SETTINGS_FAILED',
          'UNSUPPORTED_ANDROID_VERSION',
          'UNSUPPORTED_API_LEVEL',
        ];

        for (final code in knownErrors) {
          if (description.contains(code)) {
            throw PlatformException(
              code: code,
              message: 'Android native operation rejected.',
            );
          }
        }

        const exceptionTypes = <String>[
          'KeyPermanentlyInvalidatedException',
          'UserNotAuthenticatedException',
          'InvalidAlgorithmParameterException',
          'UnrecoverableKeyException',
          'InvalidKeyException',
          'KeyStoreException',
          'GeneralSecurityException',
          'ProviderException',
          'SecurityException',
          'IllegalStateException',
          'IllegalArgumentException',
          'NoSuchMethodError',
          'NoClassDefFoundError',
          'ClassNotFoundException',
          'UnsatisfiedLinkError',
          'JNIException',
          'JniException',
        ];

        for (final type in exceptionTypes) {
          if (description.contains(type)) {
            throw PlatformException(
              code: failureCode,
              message: 'Android exception: $type',
            );
          }
        }

        throw PlatformException(
          code: failureCode,
          message: 'Android exception: ${error.runtimeType}',
        );
      }

      _fail(failureCode);
    } finally {
      _active = false;
    }
  }

  static T _androidKey<T>(String keyId, T Function(JString) action) {
    final alias = _alias(keyId).toJString();

    try {
      return action(alias);
    } finally {
      alias.release();
    }
  }

  static Uint8List _androidPublicKey(JByteArray? value) {
    if (value == null) {
      _fail('PUBLIC_KEY_UNAVAILABLE');
    }

    try {
      if (value.length != 91) {
        _fail('INVALID_PUBLIC_KEY');
      }

      return Uint8List.fromList(
        List<int>.generate(value.length, (index) => value[index] & 0xff),
      );
    } finally {
      value.release();
    }
  }

  static Uint8List _iosPublicKey(NSData? value) {
    if (value == null || value.length != 91) {
      _fail('INVALID_PUBLIC_KEY');
    }

    return value.toList();
  }

  static String _encodePublicKey(Uint8List bytes) {
    const prefix = <int>[
      0x30,
      0x59,
      0x30,
      0x13,
      0x06,
      0x07,
      0x2a,
      0x86,
      0x48,
      0xce,
      0x3d,
      0x02,
      0x01,
      0x06,
      0x08,
      0x2a,
      0x86,
      0x48,
      0xce,
      0x3d,
      0x03,
      0x01,
      0x07,
      0x03,
      0x42,
      0x00,
      0x04,
    ];

    if (bytes.length != 91) {
      _fail('INVALID_PUBLIC_KEY');
    }

    for (var i = 0; i < prefix.length; i++) {
      if (bytes[i] != prefix[i]) {
        _fail('INVALID_PUBLIC_KEY');
      }
    }

    return base64Encode(bytes);
  }

  static Future<void> createProtectedKey(String keyId) async {
    keyId = NativeKeyIdentifier.derive(keyId);
    _validateKey(keyId);

    await _exclusive<void>('KEY_CREATION_FAILED', () async {
      final bytes = Platform.isAndroid
          ? _androidKey(
              keyId,
              (alias) => _androidPublicKey(SecureKeyManager.create(alias)),
            )
          : _iosPublicKey(
              SecureKeyProbe.createProtectedKey(keyId.toNSString()),
            );

      _encodePublicKey(bytes);
    });
  }

  static Future<String> getPublicKey(String keyId) async {
    keyId = NativeKeyIdentifier.derive(keyId);
    _validateKey(keyId);

    return _exclusive<String>('PUBLIC_KEY_UNAVAILABLE', () async {
      final bytes = Platform.isAndroid
          ? _androidKey(
              keyId,
              (alias) =>
                  _androidPublicKey(SecureKeyManager.getPublicKey(alias)),
            )
          : _iosPublicKey(SecureKeyProbe.publicKeyForKeyId(keyId.toNSString()));

      return _encodePublicKey(bytes);
    });
  }

  static Future<void> deleteProtectedKey(String keyId) async {
    keyId = NativeKeyIdentifier.derive(keyId);
    _validateKey(keyId);

    await _exclusive<void>('KEY_DELETION_FAILED', () async {
      final deleted = Platform.isAndroid
          ? _androidKey(keyId, SecureKeyManager.delete)
          : SecureKeyProbe.deleteProtectedKey(keyId.toNSString());

      if (!deleted) {
        _fail('KEY_DELETION_FAILED');
      }
    });
  }

  static Future<String> signChallenge({
    required String keyId,
    required String challenge,
  }) async {
    keyId = NativeKeyIdentifier.derive(keyId);
    _validateKey(keyId);

    if (challenge.length > 684) {
      throw ArgumentError('Challenge too large.');
    }

    final bytes = base64Decode(challenge);

    try {
      if (bytes.length < 32 ||
          bytes.length > 512 ||
          base64Encode(bytes) != challenge) {
        throw ArgumentError('Invalid canonical Base64 challenge.');
      }

      return await _exclusive<String>('SIGNATURE_UNAVAILABLE', () async {
        final NativeSecureResult result;

        if (Platform.isAndroid) {
          final operation = NativeSecureController.start(
            alias: _alias(keyId),
            challenge: bytes,
          );

          result = await operation.result.timeout(
            const Duration(seconds: 70),
            onTimeout: () {
              _faulted = true;

              try {
                operation.cancel();
              } catch (_) {
                // Remain fail closed.
              }

              _fail('NATIVE_OPERATION_TIMEOUT');
            },
          );
        } else {
          result = await _ios.authenticateAndSign(
            challenge: bytes,
            keyId: keyId,
            reason: 'Confirm your identity',
          );
        }

        try {
          if (!result.succeeded || result.signature == null) {
            _fail(result.error ?? 'SIGNATURE_UNAVAILABLE');
          }

          return base64Encode(result.signature!);
        } finally {
          wipeSignature(result.signature);
        }
      });
    } finally {
      bytes.fillRange(0, bytes.length, 0);
    }
  }

  static Future<void> openBiometricEnrollment() async {
    await _exclusive<void>('BIOMETRIC_SETTINGS_FAILED', () async {
      final bool opened;

      if (Platform.isAndroid) {
        opened = NativeSecureController.openBiometricEnrollment();
      } else {
        opened = await launchUrl(
          Uri.parse('app-settings:'),
          mode: LaunchMode.externalApplication,
        );
      }

      if (!opened) {
        _fail('BIOMETRIC_SETTINGS_FAILED');
      }
    });
  }
}
