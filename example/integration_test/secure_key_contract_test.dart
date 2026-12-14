import 'dart:convert';
import 'dart:math';

import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';
import 'package:biometric_auth_plugin/biometric_auth_plugin.dart';

void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();

  testWidgets(
    'Native protected key lifecycle contract',
    (tester) async {
      final random = Random.secure();

      final suffix = base64UrlEncode(
        List<int>.generate(
          32,
          (_) => random.nextInt(256),
        ),
      ).replaceAll('=', '');

      final keyId = 'qa_native_contract_$suffix';

      var creationAttempted = false;

      Future<void> expectMissing() async {
        await expectLater(
          SecureBiometrics.getPublicKey(keyId),
          throwsA(
            isA<PlatformException>().having(
              (error) => error.code,
              'code',
              'KEY_NOT_FOUND',
            ),
          ),
        );
      }

      try {
        await expectMissing();

        debugPrint('NATIVE CHECK 1: MISSING KEY PASSED');

        creationAttempted = true;

        await SecureBiometrics.createProtectedKey(keyId);

        debugPrint('NATIVE CHECK 2: KEY CREATION PASSED');

        final publicKey = await SecureBiometrics.getPublicKey(keyId);

        expect(publicKey, isNotEmpty);
        expect(base64Decode(publicKey), isNotEmpty);

        debugPrint('NATIVE CHECK 3: PUBLIC KEY PASSED');

        await expectLater(
          SecureBiometrics.createProtectedKey(keyId),
          throwsA(
            isA<PlatformException>().having(
              (error) => error.code,
              'code',
              'KEY_ALREADY_EXISTS',
            ),
          ),
        );

        debugPrint('NATIVE CHECK 4: DUPLICATE REJECTED');

        final preservedKey = await SecureBiometrics.getPublicKey(keyId);

        expect(preservedKey, publicKey);

        debugPrint('NATIVE CHECK 5: ORIGINAL KEY PRESERVED');

        await SecureBiometrics.deleteProtectedKey(keyId);

        debugPrint('NATIVE CHECK 6: KEY DELETED');

        await expectMissing();

        creationAttempted = false;

        debugPrint('NATIVE CHECK 7: DELETION VERIFIED');
      } finally {
        if (creationAttempted) {
          await SecureBiometrics.deleteProtectedKey(keyId);
        }
      }
    },
  );
}
