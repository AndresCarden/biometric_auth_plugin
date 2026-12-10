import 'dart:async';
import 'dart:typed_data';

import 'ecdsa_der_validator.dart';

final class NativeSecureResult {
  const NativeSecureResult({
    required this.operationId,
    this.signature,
    this.error,
    this.nativeCode,
  });

  final int operationId;
  final Uint8List? signature;
  final String? error;
  final int? nativeCode;

  bool get succeeded =>
      operationId > 0 &&
      signature != null &&
      EcdsaDerValidator.isValid(signature) &&
      error == null;
}

void wipeSignature(Uint8List? bytes) {
  if (bytes != null) {
    bytes.fillRange(0, bytes.length, 0);
  }
}

/// Executes cleanup without allowing a failed cleanup to authorize a result.
bool attemptNativeCleanup(void Function() cleanup) {
  try {
    cleanup();
    return true;
  } catch (_) {
    return false;
  }
}

/// Owns one operation and delivers at most one terminal result.
final class NativeCallbackGate {
  NativeCallbackGate({required bool Function(int) cancel}) : _cancel = cancel;

  final bool Function(int) _cancel;

  final _completion = Completer<NativeSecureResult>();

  int? _ownerId;
  NativeSecureResult? _pending;
  bool _duplicate = false;
  bool _ready = false;
  bool _closed = false;

  Future<NativeSecureResult> get result => _completion.future;

  bool get isCompleted => _closed;

  int? get ownerId => _ownerId;

  void bindOwner(int id) {
    if (_ownerId != null || id < 0 || _closed) {
      throw StateError('INVALID_OPERATION_OWNER');
    }

    _ownerId = id;
  }

  void _cancelOwner() {
    final id = _ownerId;

    if (id != null && id > 0) {
      try {
        _cancel(id);
      } catch (_) {
        // A cancellation failure cannot authorize a signature.
      }
    }
  }

  void _complete(NativeSecureResult value) {
    if (_closed) {
      wipeSignature(value.signature);
      return;
    }

    _closed = true;
    _completion.complete(value);
  }

  void fail(String error) {
    if (_closed) {
      return;
    }

    wipeSignature(_pending?.signature);
    _pending = null;

    // Close before invoking cancellation to prevent reentrant delivery.
    _complete(NativeSecureResult(operationId: _ownerId ?? 0, error: error));

    _cancelOwner();
  }

  void abortStartup() {
    fail('NATIVE_START_FAILED');
  }

  void open() {
    if (_closed) {
      return;
    }

    if (_ownerId == null) {
      fail('INVALID_OPERATION_OWNER');
      return;
    }

    _ready = true;

    if (_duplicate) {
      fail('DUPLICATE_NATIVE_CALLBACK');
      return;
    }

    final pending = _pending;
    _pending = null;

    if (pending != null) {
      accept(pending);
    }
  }

  void accept(NativeSecureResult value) {
    if (_closed) {
      wipeSignature(value.signature);
      return;
    }

    if (!_ready) {
      if (_pending != null || _duplicate) {
        wipeSignature(_pending?.signature);
        wipeSignature(value.signature);

        _pending = null;
        _duplicate = true;
        return;
      }

      _pending = value;
      return;
    }

    if (value.operationId != _ownerId) {
      wipeSignature(value.signature);
      fail('OPERATION_ID_MISMATCH');
      return;
    }

    if (value.error == 'NATIVE_CLEANUP_FAILED' ||
        value.error == 'NATIVE_CALLBACK_FAILED') {
      wipeSignature(value.signature);
      fail(value.error!);
      return;
    }

    if (value.error != null) {
      wipeSignature(value.signature);

      _complete(
        NativeSecureResult(
          operationId: value.operationId,
          error: value.error,
          nativeCode: value.nativeCode,
        ),
      );

      return;
    }

    if (!value.succeeded) {
      wipeSignature(value.signature);
      fail('INVALID_NATIVE_SIGNATURE');
      return;
    }

    _complete(value);
  }

  void acceptAfterCleanup(NativeSecureResult value, bool Function() cleanup) {
    var cleaned = false;

    try {
      cleaned = cleanup();
    } catch (_) {
      cleaned = false;
    }

    if (!cleaned) {
      wipeSignature(value.signature);

      accept(
        NativeSecureResult(
          operationId: value.operationId,
          error: 'NATIVE_CLEANUP_FAILED',
        ),
      );

      return;
    }

    accept(value);
  }
}
