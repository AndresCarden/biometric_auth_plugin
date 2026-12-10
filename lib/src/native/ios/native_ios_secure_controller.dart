import 'dart:async';
import 'dart:ffi';
import 'dart:io';
import 'dart:typed_data';

import 'package:objective_c/objective_c.dart';

import 'generated/ios_secure_biometrics.g.dart';
import 'ios_async_operation_gate.dart';
import '../native_callback_gate.dart';

typedef NativeBooleanResult = ({bool value, String? error});

/// Experimental iOS transport for the secure biometric controller.
///
/// Not a production authorization boundary. Native hardware
/// enforcement and backend verification remain mandatory.
final class NativeIosSecureController {
  NativeIosSecureController({
    this.operationTimeout = const Duration(seconds: 70),
    this.queryTimeout = const Duration(seconds: 10),
  }) {
    if (operationTimeout <= Duration.zero || queryTimeout <= Duration.zero) {
      throw ArgumentError('Invalid native timeout');
    }
  }

  final Duration operationTimeout;
  final Duration queryTimeout;

  bool _faulted = false;

  bool get faulted => _faulted;

  static IosAsyncOperationGate? _globalActive;

  IosAsyncOperationGate? _active;

  bool get hasPendingOperation => _active != null;

  static final _keyPattern = RegExp(r'^[a-f0-9]{48}$');

  Future<NativeBooleanResult> _booleanCall(
    void Function(ObjCBlock<Void Function(Bool, NSString?)> callback) invoke,
  ) async {
    if (!Platform.isIOS) {
      return (value: false, error: 'UNSUPPORTED_PLATFORM');
    }

    final result = Completer<NativeBooleanResult>();

    try {
      final callback = ObjCBlock_ffiVoid_bool_NSString.listener((value, error) {
        if (result.isCompleted) {
          _faulted = true;
          return;
        }

        try {
          result.complete((value: value, error: error?.toDartString()));
        } catch (_) {
          _faulted = true;

          result.complete((value: false, error: 'NATIVE_CALLBACK_FAILED'));
        }
      }, keepIsolateAlive: false);

      invoke(callback);

      return await result.future.timeout(
        queryTimeout,
        onTimeout: () {
          _faulted = true;

          const failure = (value: false, error: 'NATIVE_QUERY_TIMEOUT');

          if (!result.isCompleted) {
            result.complete(failure);
          }

          return failure;
        },
      );
    } catch (_) {
      _faulted = true;

      return (value: false, error: 'NATIVE_INVOCATION_FAILED');
    }
  }

  Future<NativeBooleanResult> queryBusy() async {
    final result = await _booleanCall(SecureAsyncBridge.queryBusy);

    if (result.error != null) {
      _faulted = true;
    }

    return result;
  }

  Future<bool> _cancelNative(int id) async {
    if (id <= 0) {
      return false;
    }

    final result = await _booleanCall((callback) {
      SecureAsyncBridge.cancelOperation(id, completion: callback);
    });

    if (result.error != null) {
      _faulted = true;
      return false;
    }

    return result.value;
  }

  NativeSecureResult _failure(String error) {
    return NativeSecureResult(operationId: 0, error: error, nativeCode: -1);
  }

  void cancelPendingOperation() {
    final operation = _active;

    if (operation == null || operation.isCompleted) {
      return;
    }

    // A Dart cancellation does not establish that the native
    // worker has already stopped.
    _faulted = true;
    operation.cancel();
  }

  Future<NativeSecureResult> authenticateAndSign({
    required Uint8List challenge,
    required String keyId,
    required String reason,
  }) async {
    if (!Platform.isIOS) {
      return _failure('UNSUPPORTED_PLATFORM');
    }

    if (_faulted) {
      return _failure('NATIVE_WRAPPER_FAULT');
    }

    if (_globalActive != null) {
      return _failure('BIOMETRIC_BUSY');
    }

    if (challenge.length < 32 ||
        challenge.length > 512 ||
        keyId.length != 48 ||
        !_keyPattern.hasMatch(keyId) ||
        reason.trim().isEmpty ||
        reason.length > 256) {
      return _failure('INVALID_NATIVE_INPUT');
    }

    final operation = IosAsyncOperationGate(
      cancel: _cancelNative,
      timeout: operationTimeout,
    );

    _active = operation;
    _globalActive = operation;

    Uint8List? ownedChallenge;

    try {
      ownedChallenge = Uint8List.fromList(challenge);

      final started = ObjCBlock_ffiVoid_Uint64_NSString.listener((id, error) {
        try {
          operation.onStarted(id, error?.toDartString());

          if (operation.protocolFault) {
            _faulted = true;
          }
        } catch (_) {
          _faulted = true;
          operation.fail('NATIVE_CALLBACK_FAILED');
        }
      }, keepIsolateAlive: false);

      final completion =
          ObjCBlock_ffiVoid_Uint64_NSData_NSString_NSInteger.listener((
            id,
            signature,
            error,
            code,
          ) {
            Uint8List? copied;

            try {
              if (operation.isCompleted) {
                return;
              }

              final nativeError = error?.toDartString();

              if (nativeError == null && signature != null) {
                final length = signature.length;

                if (id <= 0 || length < 8 || length > 72) {
                  operation.fail('INVALID_NATIVE_SIGNATURE');
                  return;
                }

                final pointer = signature.bytes.cast<Uint8>();

                if (pointer.address == 0) {
                  operation.fail('INVALID_NATIVE_SIGNATURE');
                  return;
                }

                copied = signature.toList();
                if (copied.length != length) {
                  wipeSignature(copied);
                  copied = null;
                  operation.fail('INVALID_NATIVE_SIGNATURE');
                  return;
                }
              }

              operation.onTerminal(
                NativeSecureResult(
                  operationId: id,
                  signature: copied,
                  error: nativeError,
                  nativeCode: code,
                ),
              );

              // Ownership has transferred to the callback gate.
              copied = null;
            } catch (_) {
              _faulted = true;

              wipeSignature(copied);

              operation.fail('NATIVE_CALLBACK_FAILED');
            }
          }, keepIsolateAlive: false);

      SecureAsyncBridge.authenticateAndSign(
        ownedChallenge.toNSData(),
        keyId: keyId.toNSString(),
        reason: reason.toNSString(),
        started: started,
        completion: completion,
      );
    } catch (_) {
      _faulted = true;
      operation.abortStartup();
    } finally {
      wipeSignature(ownedChallenge);
    }

    try {
      final result = await operation.result;

      // Fail closed on ambiguous native operation state.
      if (operation.protocolFault ||
          operation.cancellationFailed ||
          result.error == 'NATIVE_OPERATION_TIMEOUT' ||
          result.error == 'NATIVE_START_FAILED' ||
          result.error == 'NATIVE_START_TIMEOUT' ||
          result.error == 'NATIVE_BRIDGE_FAULT' ||
          result.error == 'NATIVE_BRIDGE_EXCEPTION' ||
          result.error == 'NATIVE_CALLBACK_FAILED' ||
          result.error == 'OPERATION_ID_MISMATCH' ||
          result.error == 'DUPLICATE_NATIVE_CALLBACK' ||
          result.error == 'DUPLICATE_NATIVE_START' ||
          result.error == 'INVALID_NATIVE_SIGNATURE') {
        _faulted = true;
      }

      if (_faulted && result.succeeded) {
        wipeSignature(result.signature);
        return _failure('NATIVE_WRAPPER_FAULT');
      }

      return result;
    } finally {
      if (identical(_active, operation)) {
        _active = null;

        if (identical(_globalActive, operation)) {
          _globalActive = null;
        }
      }
    }
  }
}
