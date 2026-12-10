import 'dart:convert';
import 'dart:io';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:biometric_auth_plugin/src/secure_biometrics.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  test('Enrollment rejects unsupported platforms', () async {
    await expectLater(
      SecureBiometrics.openBiometricEnrollment(),
      throwsA(
        isA<PlatformException>().having(
          (error) => error.code,
          'code',
          'UNSUPPORTED_PLATFORM',
        ),
      ),
    );
  }, skip: Platform.isAndroid || Platform.isIOS);

  const keyId = 'test-customer-123';

  final challenge = base64Encode(List<int>.generate(32, (i) => i));

  final unsupportedPlatform = isA<PlatformException>().having(
    (error) => error.code,
    'code',
    'UNSUPPORTED_PLATFORM',
  );

  group('SecureBiometrics input validation', () {
    for (final invalid in ['', ' ', '\n\t']) {
      test('create rejects invalid identifier ${invalid.codeUnits}', () async {
        await expectLater(
          SecureBiometrics.createProtectedKey(invalid),
          throwsArgumentError,
        );
      });

      test('get rejects invalid identifier ${invalid.codeUnits}', () async {
        await expectLater(
          SecureBiometrics.getPublicKey(invalid),
          throwsArgumentError,
        );
      });

      test('delete rejects invalid identifier ${invalid.codeUnits}', () async {
        await expectLater(
          SecureBiometrics.deleteProtectedKey(invalid),
          throwsArgumentError,
        );
      });

      test('sign rejects invalid identifier ${invalid.codeUnits}', () async {
        await expectLater(
          SecureBiometrics.signChallenge(keyId: invalid, challenge: challenge),
          throwsArgumentError,
        );
      });
    }

    final invalidChallenges = <String, String>{
      'empty': '',
      'malformed': '%%%invalid%%%',
      '31 bytes': base64Encode(List.filled(31, 1)),
      '513 bytes': base64Encode(List.filled(513, 1)),
      'noncanonical': challenge.replaceAll('=', ''),
      'whitespace': '$challenge\n',
      'oversized encoded input': List.filled(4096, 'A').join(),
    };

    for (final entry in invalidChallenges.entries) {
      test('rejects ${entry.key} challenge', () async {
        await expectLater(
          SecureBiometrics.signChallenge(keyId: keyId, challenge: entry.value),
          throwsArgumentError,
        );
      });
    }
  });

  group('SecureBiometrics unsupported host fails closed', () {
    test('create does not report false success', () async {
      await expectLater(
        SecureBiometrics.createProtectedKey(keyId),
        throwsA(unsupportedPlatform),
      );
    });

    test('get does not return a synthetic public key', () async {
      await expectLater(
        SecureBiometrics.getPublicKey(keyId),
        throwsA(unsupportedPlatform),
      );
    });

    test('delete does not report false success', () async {
      await expectLater(
        SecureBiometrics.deleteProtectedKey(keyId),
        throwsA(unsupportedPlatform),
      );
    });

    for (final length in [32, 64, 128, 256, 512]) {
      test('accepts $length bytes before platform rejection', () async {
        await expectLater(
          SecureBiometrics.signChallenge(
            keyId: keyId,
            challenge: base64Encode(List.filled(length, 1)),
          ),
          throwsA(unsupportedPlatform),
        );
      });
    }
  }, skip: Platform.isAndroid || Platform.isIOS);
}
