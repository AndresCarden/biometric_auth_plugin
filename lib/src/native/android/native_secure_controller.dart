import 'generated/android_secure_key_manager.g.dart' as key_manager;

import 'dart:async';
import 'dart:io';
import 'dart:typed_data';
import 'dart:ui';

import 'package:jni/jni.dart';
import 'package:jni_flutter/jni_flutter.dart';

import '../ecdsa_der_validator.dart';
import '../native_callback_gate.dart';

export '../native_callback_gate.dart' show NativeSecureResult;
import 'generated/android_secure_controller_bindings.g.dart';

/// Overwrites the owned Java byte array before releasing its JNI reference.
void _wipeAndReleaseNativeBytes(JByteArray bytes) {
  try {
    final length = bytes.length;

    // Legitimate challenges are limited to 512 bytes.
    // Legitimate P-256 DER signatures are limited to 72 bytes.
    // Never iterate over an unbounded malformed native buffer.
    final wipeLength = length > 512 ? 512 : length;

    for (var index = 0; index < wipeLength; index++) {
      bytes[index] = 0;
    }

    if (length > 512) {
      throw StateError('NATIVE_BUFFER_LIMIT_EXCEEDED');
    }
  } finally {
    bytes.release();
  }
}

final class NativeSecureOperation {
  NativeSecureOperation._(this.operationId, this.result);

  final int operationId;

  final Future<NativeSecureResult> result;

  bool cancel() {
    if (operationId <= 0) {
      return false;
    }

    return NativeSecureController.cancel(operationId);
  }
}

abstract final class NativeSecureController {
  static bool openBiometricEnrollment() {
    return _withActivity((activity) {
      if (activity == null) {
        return false;
      }

      final nativeActivity = activity.as(
        key_manager.Activity.type,
        releaseOriginal: false,
      );

      try {
        return key_manager.SecureKeyManager.openBiometricEnrollment(
          nativeActivity,
        );
      } finally {
        nativeActivity.release();
      }
    });
  }

  static void _requireMainThread() {
    if (!Platform.isAndroid) {
      throw UnsupportedError('Android required');
    }

    final looper = JClass.forName('android/os/Looper');

    try {
      final currentMethod = looper.staticMethodId(
        'myLooper',
        '()Landroid/os/Looper;',
      );

      final mainMethod = looper.staticMethodId(
        'getMainLooper',
        '()Landroid/os/Looper;',
      );

      final current = currentMethod.callNullable(looper, JObject.type, []);

      try {
        final main = mainMethod.callNullable(looper, JObject.type, []);

        try {
          if (current == null || main == null) {
            throw StateError('MAIN_THREAD_REQUIRED');
          }

          final equals = looper.instanceMethodId(
            'equals',
            '(Ljava/lang/Object;)Z',
          );

          final same = equals.call(current, jboolean.type, [main]);

          if (!same) {
            throw StateError('MAIN_THREAD_REQUIRED');
          }
        } finally {
          main?.release();
        }
      } finally {
        current?.release();
      }
    } finally {
      looper.release();
    }
  }

  static T _withActivity<T>(T Function(Activity?) action) {
    _requireMainThread();

    final engineId = PlatformDispatcher.instance.engineId;

    if (engineId == null) {
      throw StateError('ENGINE_UNAVAILABLE');
    }

    final original = androidActivity(engineId);

    if (original == null) {
      return action(null);
    }

    try {
      if (!original.isA(Activity.type)) {
        throw StateError('INVALID_ACTIVITY_TYPE');
      }

      final activity = original.as(Activity.type, releaseOriginal: false);

      try {
        return action(activity);
      } finally {
        activity.release();
      }
    } finally {
      original.release();
    }
  }

  static int capability() {
    return _withActivity(SecureBiometricController.canAuthenticate);
  }

  static bool get isBusy {
    _requireMainThread();

    return SecureBiometricController.isBusy;
  }

  static bool cancel(int operationId) {
    _requireMainThread();

    if (operationId <= 0) {
      return false;
    }

    return SecureBiometricController.cancel(operationId);
  }

  static NativeSecureOperation start({
    required String alias,
    required List<int> challenge,
  }) {
    _requireMainThread();

    if (challenge.any((value) => value < 0 || value > 255)) {
      throw ArgumentError('Invalid challenge byte');
    }

    // Reject oversized challenges before allocating native resources.
    if (challenge.length > 512) {
      return NativeSecureOperation._(
        0,
        Future<NativeSecureResult>.value(
          const NativeSecureResult(
            operationId: 0,
            error: 'INVALID_CHALLENGE',
            nativeCode: -1,
          ),
        ),
      );
    }

    final gate = NativeCallbackGate(cancel: NativeSecureController.cancel);

    final callback = SecureBiometricController$Callback.implement(
      $SecureBiometricController$Callback(
        onSuccess$async: true,
        onError$async: true,

        onSuccess: (id, bytes) {
          Uint8List? copied;

          var result = NativeSecureResult(
            operationId: id,
            error: 'INVALID_NATIVE_SIGNATURE',
          );

          try {
            if (id > 0 && bytes != null) {
              final length = bytes.length;

              if (length >= 8 && length <= 72) {
                copied = Uint8List(length);

                for (var index = 0; index < length; index++) {
                  copied[index] = bytes[index] & 0xff;
                }

                if (EcdsaDerValidator.isValid(copied)) {
                  result = NativeSecureResult(
                    operationId: id,
                    signature: copied,
                  );
                } else {
                  wipeSignature(copied);
                }
              }
            }
          } catch (_) {
            wipeSignature(copied);

            result = NativeSecureResult(
              operationId: id,
              error: 'NATIVE_CALLBACK_FAILED',
            );
          }

          gate.acceptAfterCleanup(
            result,
            () => attemptNativeCleanup(() {
              if (bytes != null) {
                _wipeAndReleaseNativeBytes(bytes);
              }
            }),
          );
        },

        onError: (id, code, nativeCode) {
          NativeSecureResult result;

          try {
            result = NativeSecureResult(
              operationId: id,
              error: code?.toDartString() ?? 'UNKNOWN_NATIVE_ERROR',
              nativeCode: nativeCode,
            );
          } catch (_) {
            result = NativeSecureResult(
              operationId: id,
              error: 'NATIVE_CALLBACK_FAILED',
            );
          }

          gate.acceptAfterCleanup(
            result,
            () => attemptNativeCleanup(() {
              code?.release();
            }),
          );
        },
      ),
    );

    try {
      final nativeAlias = alias.toJString();

      try {
        final input = JByteArray.of(
          challenge.map((value) => value.toSigned(8)),
        );

        try {
          _withActivity((activity) {
            final id = SecureBiometricController.authenticateAndSign(
              activity,
              nativeAlias,
              input,
              callback,
            );

            // Capture ownership before Activity cleanup can throw.
            gate.bindOwner(id);
          });
        } finally {
          _wipeAndReleaseNativeBytes(input);
        }
      } finally {
        nativeAlias.release();
      }
    } catch (_) {
      gate.abortStartup();
      rethrow;
    } finally {
      final released = attemptNativeCleanup(callback.release);

      if (!released) {
        gate.fail('NATIVE_CALLBACK_RELEASE_FAILED');
      }
    }

    final id = gate.ownerId;

    if (id == null) {
      gate.abortStartup();
      throw StateError('INVALID_OPERATION_OWNER');
    }

    gate.open();

    if (!gate.isCompleted) {
      final watchdog = Timer(
        const Duration(seconds: 70),
        () => gate.fail('NATIVE_CALLBACK_TIMEOUT'),
      );

      unawaited(
        gate.result.then<void>((_) {
          watchdog.cancel();
        }),
      );
    }

    return NativeSecureOperation._(id, gate.result);
  }
}
