import 'dart:convert';
import 'dart:math';

import 'package:flutter/foundation.dart';
import 'package:flutter/widgets.dart';
// Test-only inspection of the plugin's resolved JNI dependency.
// ignore: depend_on_referenced_packages
import 'package:jni/jni.dart';
// Test-only inspection of the resolved Flutter Activity bridge.
// ignore: depend_on_referenced_packages
import 'package:jni_flutter/jni_flutter.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';
import 'package:biometric_auth_plugin/biometric_auth_plugin.dart';

bool _activityReady() {
  final engineId = PlatformDispatcher.instance.engineId;

  if (engineId == null) {
    debugPrint('ACTIVITY CHECK: ENGINE_UNAVAILABLE');
    return false;
  }

  final activity = androidActivity(engineId);

  if (activity == null) {
    debugPrint('ACTIVITY CHECK: NULL_ACTIVITY');
    return false;
  }

  try {
    final activityClass = JClass.forName(
      'android/app/Activity',
    );

    try {
      final finishing = activityClass
          .instanceMethodId('isFinishing', '()Z')
          .call(activity, jboolean.type, []);

      final destroyed = activityClass
          .instanceMethodId('isDestroyed', '()Z')
          .call(activity, jboolean.type, []);

      final focused = activityClass
          .instanceMethodId('hasWindowFocus', '()Z')
          .call(activity, jboolean.type, []);

      debugPrint(
        'ACTIVITY CHECK: '
        'finishing=$finishing '
        'destroyed=$destroyed '
        'focused=$focused',
      );

      return !finishing && !destroyed && focused;
    } finally {
      activityClass.release();
    }
  } finally {
    activity.release();
  }
}

Future<void> _waitForForeground(
  WidgetTester tester,
) async {
  for (var attempt = 0; attempt < 20; attempt++) {
    await tester.pump();

    final ready = await tester.runAsync(() async {
      final resumed =
          WidgetsBinding.instance.lifecycleState == AppLifecycleState.resumed;

      final activityReady = _activityReady();

      if (resumed && activityReady) {
        return true;
      }

      await Future<void>.delayed(
        const Duration(milliseconds: 250),
      );

      return false;
    });

    if (ready == true) {
      debugPrint('FOREGROUND CHECK: PASSED');
      return;
    }
  }

  fail('Foreground Activity was not available.');
}

void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();

  testWidgets(
    'Native biometric signature contract',
    (tester) async {
      await tester.pumpWidget(
        const Directionality(
          textDirection: TextDirection.ltr,
          child: ColoredBox(
            color: Color(0xFFFFFFFF),
            child: Center(
              child: Text(
                'Secure biometric signature QA',
                style: TextStyle(
                  color: Color(0xFF000000),
                  fontSize: 18,
                ),
              ),
            ),
          ),
        ),
      );

      await tester.pumpAndSettle();

      await _waitForForeground(tester);

      final random = Random.secure();

      List<int> randomBytes() => List<int>.generate(
            32,
            (_) => random.nextInt(256),
          );

      final suffix = base64UrlEncode(
        randomBytes(),
      ).replaceAll('=', '');

      final keyId = 'qa_signature_$suffix';

      final challenge = base64Encode(randomBytes());

      var creationAttempted = false;

      try {
        creationAttempted = true;

        await SecureBiometrics.createProtectedKey(keyId);

        debugPrint('SIGNATURE CHECK 1: KEY CREATED');

        final publicKey = await SecureBiometrics.getPublicKey(keyId);

        expect(publicKey, isNotEmpty);
        expect(base64Decode(publicKey), isNotEmpty);

        debugPrint('SIGNATURE CHECK 2: PUBLIC KEY AVAILABLE');

        await _waitForForeground(tester);

        debugPrint(
          'ACTION REQUIRED: AUTHENTICATE FINGERPRINT',
        );

        final signature = await SecureBiometrics.signChallenge(
          keyId: keyId,
          challenge: challenge,
        );

        expect(signature, isNotEmpty);

        final decoded = base64Decode(signature);

        expect(decoded, isNotEmpty);
        expect(decoded.first, 0x30);
        expect(decoded.length, inInclusiveRange(8, 72));

        debugPrint('SIGNATURE CHECK 3: NATIVE SIGNATURE RETURNED');
        debugPrint('SIGNATURE CHECK 4: DER STRUCTURE CHECKED');

        final currentPublicKey = await SecureBiometrics.getPublicKey(keyId);

        expect(currentPublicKey, publicKey);

        debugPrint('SIGNATURE CHECK 5: KEY IDENTITY PRESERVED');

        // Ephemeral QA vector: public information only.
        debugPrint(
          'QA_CRYPTO_VECTOR: ${jsonEncode({
                'publicKey': publicKey,
                'challenge': challenge,
                'signature': signature,
              })}',
        );
      } finally {
        if (creationAttempted) {
          await SecureBiometrics.deleteProtectedKey(keyId);
          debugPrint('SIGNATURE CHECK 6: TEST KEY DELETED');
        }
      }
    },
    timeout: const Timeout(Duration(minutes: 3)),
  );
}
