import 'dart:async';

import '../native_callback_gate.dart';

typedef ScopedNativeCancellation = Future<bool> Function(int);

/// Coordinates independently delivered startup and terminal callbacks.
///
/// This class does not authorize native work. It only controls whether
/// a native result may be delivered to the Dart consumer.
final class IosAsyncOperationGate {
  IosAsyncOperationGate({
    required ScopedNativeCancellation cancel,
    Duration timeout = const Duration(seconds: 70),
  }) : _cancel = cancel {
    if (timeout <= Duration.zero) {
      throw ArgumentError.value(timeout, 'timeout');
    }

    _clock.start();

    _timeout = timeout;

    _gate = NativeCallbackGate(
      cancel: (id) {
        _requestCancellation(id);
        return true;
      },
    );

    _timer = Timer(timeout, () {
      fail('NATIVE_OPERATION_TIMEOUT');
    });

    unawaited(
      _gate.result.then<void>((_) {
        _timer.cancel();
        _clock.stop();
      }),
    );
  }

  final ScopedNativeCancellation _cancel;

  final Stopwatch _clock = Stopwatch();

  final Set<int> _cancellationRequests = <int>{};

  late final NativeCallbackGate _gate;

  late final Timer _timer;

  late final Duration _timeout;

  bool _startupReceived = false;

  bool _startupFailed = false;

  bool _cancellationFailed = false;

  bool _protocolFault = false;

  Future<NativeSecureResult> get result => _gate.result;

  bool get isCompleted => _gate.isCompleted;

  bool get startupReceived => _startupReceived;

  bool get cancellationFailed => _cancellationFailed;

  bool get protocolFault => _protocolFault;

  int? get ownerId => _gate.ownerId;

  void _requestCancellation(int id) {
    if (id <= 0 || !_cancellationRequests.add(id)) {
      return;
    }

    unawaited(_cancelSafely(id));
  }

  Future<void> _cancelSafely(int id) async {
    try {
      final cancelled = await _cancel(id);

      if (!cancelled) {
        _cancellationFailed = true;
      }
    } catch (_) {
      _cancellationFailed = true;
    }
  }

  void _checkDeadline() {
    if (!_gate.isCompleted && _clock.elapsed >= _timeout) {
      fail('NATIVE_OPERATION_TIMEOUT');
    }
  }

  /// Startup and terminal callbacks may arrive in either order.
  void onStarted(int id, String? error) {
    _checkDeadline();

    if (_startupReceived) {
      _protocolFault = true;

      // Never cancel a foreign identifier from a duplicate callback.
      fail('DUPLICATE_NATIVE_START');

      return;
    }

    _startupReceived = true;

    if (_gate.isCompleted) {
      // A late initial startup acknowledgement may identify work
      // accepted after the Dart consumer has already timed out.
      if (id > 0 && error == null) {
        _requestCancellation(id);
      } else if (id < 0 || (id > 0 && error != null)) {
        _protocolFault = true;
      }

      return;
    }

    if (id < 0 || (id > 0 && error != null)) {
      _startupFailed = true;
      _protocolFault = true;

      fail('INVALID_NATIVE_START');

      return;
    }

    if (error != null) {
      _startupFailed = true;

      fail(error.isEmpty ? 'NATIVE_START_FAILED' : error);

      return;
    }

    try {
      _gate.bindOwner(id);
      _gate.open();
    } catch (_) {
      _startupFailed = true;
      _protocolFault = true;

      fail('NATIVE_START_FAILED');
    }
  }

  void onTerminal(NativeSecureResult value) {
    _checkDeadline();

    if (_startupFailed || _gate.isCompleted) {
      wipeSignature(value.signature);
      return;
    }

    _gate.accept(value);
  }

  void fail(String error) {
    _gate.fail(error);
    _timer.cancel();
    _clock.stop();
  }

  void abortStartup() {
    _startupFailed = true;
    fail('NATIVE_START_FAILED');
  }

  void cancel() {
    fail('NATIVE_OPERATION_CANCELLED');
  }
}
