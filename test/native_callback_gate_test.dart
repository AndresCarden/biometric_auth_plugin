import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';

import 'package:biometric_auth_plugin/src/native/native_callback_gate.dart';

Uint8List signature() => Uint8List.fromList([48, 6, 2, 1, 1, 2, 1, 1]);

NativeSecureResult success(int id, Uint8List bytes) =>
    NativeSecureResult(operationId: id, signature: bytes);

void main() {
  late List<int> cancelled;
  late NativeCallbackGate gate;

  setUp(() {
    cancelled = [];

    gate = NativeCallbackGate(
      cancel: (id) {
        cancelled.add(id);
        return true;
      },
    );
  });

  void ready([int id = 7]) {
    gate.bindOwner(id);
    gate.open();
  }

  test('01 - Valid result delivered after cleanup', () async {
    ready();

    var cleaned = false;

    gate.acceptAfterCleanup(success(7, signature()), () {
      expect(gate.isCompleted, isFalse);
      cleaned = true;
      return true;
    });

    expect(cleaned, isTrue);
    expect((await gate.result).succeeded, isTrue);
    expect(cancelled, isEmpty);
  });

  test('02 - Cleanup failure rejects signature', () async {
    ready();

    final bytes = signature();

    gate.acceptAfterCleanup(success(7, bytes), () => false);

    final result = await gate.result;

    expect(result.succeeded, isFalse);
    expect(result.error, 'NATIVE_CLEANUP_FAILED');
    expect(result.signature, isNull);
    expect(bytes, everyElement(0));
  });

  test('03 - Cleanup exception rejects signature', () async {
    ready();

    final bytes = signature();

    gate.acceptAfterCleanup(success(7, bytes), () {
      throw StateError('cleanup failure');
    });

    expect((await gate.result).error, 'NATIVE_CLEANUP_FAILED');
    expect(bytes, everyElement(0));
  });

  test('04 - Early result waits for startup completion', () async {
    gate.accept(success(7, signature()));

    expect(gate.isCompleted, isFalse);

    gate.bindOwner(7);

    expect(gate.isCompleted, isFalse);

    gate.open();

    expect((await gate.result).succeeded, isTrue);
  });

  test('05 - Duplicate early callbacks rejected', () async {
    final first = signature();
    final second = signature();

    gate.accept(success(7, first));
    gate.accept(success(7, second));

    ready();

    expect((await gate.result).error, 'DUPLICATE_NATIVE_CALLBACK');
    expect(first, everyElement(0));
    expect(second, everyElement(0));
    expect(cancelled, [7]);
  });

  test('06 - Mismatched ID cancels only owner', () async {
    ready();

    final bytes = signature();

    gate.accept(success(99, bytes));

    expect((await gate.result).error, 'OPERATION_ID_MISMATCH');
    expect(cancelled, [7]);
    expect(bytes, everyElement(0));
  });

  test('07 - Early mismatched callback rejected', () async {
    final bytes = signature();

    gate.accept(success(99, bytes));

    ready();

    expect((await gate.result).error, 'OPERATION_ID_MISMATCH');
    expect(cancelled, [7]);
    expect(bytes, everyElement(0));
  });

  test('08 - Late callback cannot change result', () async {
    ready();

    gate.fail('NATIVE_CALLBACK_TIMEOUT');

    final bytes = signature();

    gate.accept(success(7, bytes));

    expect((await gate.result).error, 'NATIVE_CALLBACK_TIMEOUT');
    expect(bytes, everyElement(0));
    expect(cancelled, [7]);
  });

  test('09 - Startup failure wipes pending result', () async {
    final bytes = signature();

    gate.bindOwner(7);
    gate.accept(success(7, bytes));

    gate.abortStartup();

    expect((await gate.result).error, 'NATIVE_START_FAILED');
    expect(bytes, everyElement(0));
    expect(cancelled, [7]);
  });

  test('10 - Startup failure without owner is safe', () async {
    gate.abortStartup();

    expect((await gate.result).operationId, 0);
    expect(cancelled, isEmpty);
  });

  test('11 - Cancellation exception cannot authorize', () async {
    final failing = NativeCallbackGate(
      cancel: (_) => throw StateError('cancel failed'),
    );

    failing.bindOwner(7);
    failing.open();
    failing.fail('NATIVE_CALLBACK_TIMEOUT');

    expect((await failing.result).succeeded, isFalse);
  });

  test('12 - Reentrant cancellation cannot authorize', () async {
    late NativeCallbackGate reentrant;

    final bytes = signature();

    reentrant = NativeCallbackGate(
      cancel: (id) {
        reentrant.accept(success(id, bytes));
        return true;
      },
    );

    reentrant.bindOwner(7);
    reentrant.open();
    reentrant.fail('NATIVE_CALLBACK_TIMEOUT');

    expect((await reentrant.result).succeeded, isFalse);
    expect(bytes, everyElement(0));
  });

  test('13 - Native rejection with ID zero is preserved', () async {
    ready(0);

    gate.accept(
      const NativeSecureResult(operationId: 0, error: 'INVALID_KEY_ALIAS'),
    );

    expect((await gate.result).error, 'INVALID_KEY_ALIAS');
    expect(cancelled, isEmpty);
  });

  test('14 - Success with ID zero is rejected', () async {
    ready(0);

    final bytes = signature();

    gate.accept(success(0, bytes));

    expect((await gate.result).succeeded, isFalse);
    expect(bytes, everyElement(0));
    expect(cancelled, isEmpty);
  });

  test('15 - Invalid DER is rejected and wiped', () async {
    ready();

    final bytes = Uint8List.fromList([1, 2, 3]);

    gate.accept(success(7, bytes));

    expect((await gate.result).error, 'INVALID_NATIVE_SIGNATURE');
    expect(bytes, everyElement(0));
  });

  test('16 - Error cannot carry usable signature', () async {
    ready();

    final bytes = signature();

    gate.accept(
      NativeSecureResult(
        operationId: 7,
        signature: bytes,
        error: 'BIOMETRIC_CANCELLED',
      ),
    );

    final result = await gate.result;

    expect(result.signature, isNull);
    expect(result.succeeded, isFalse);
    expect(bytes, everyElement(0));
  });

  test('17 - Duplicate late result is discarded', () async {
    ready();

    final first = signature();
    final second = signature();

    gate.accept(success(7, first));
    gate.accept(success(7, second));

    expect((await gate.result).succeeded, isTrue);
    expect(second, everyElement(0));
    expect(first, isNot(everyElement(0)));
  });

  test('18 - Callback release failure rejects buffered success', () async {
    final bytes = signature();

    gate.bindOwner(7);
    gate.accept(success(7, bytes));

    gate.fail('NATIVE_CALLBACK_RELEASE_FAILED');
    gate.open();

    expect((await gate.result).error, 'NATIVE_CALLBACK_RELEASE_FAILED');

    expect(bytes, everyElement(0));
    expect(cancelled, [7]);
  });

  test('19 - Cleanup helper reports exceptions', () {
    expect(attemptNativeCleanup(() {}), isTrue);

    expect(
      attemptNativeCleanup(() {
        throw StateError('failure');
      }),
      isFalse,
    );
  });

  test('20 - Repeated failure is idempotent', () async {
    ready();

    gate.fail('FIRST_ERROR');
    gate.fail('SECOND_ERROR');

    expect((await gate.result).error, 'FIRST_ERROR');
    expect(cancelled, [7]);
  });

  test('21 - Cleanup failure cancels the owner', () async {
    ready();

    final bytes = signature();

    gate.acceptAfterCleanup(success(7, bytes), () => false);

    final result = await gate.result;

    expect(result.error, 'NATIVE_CLEANUP_FAILED');
    expect(result.succeeded, isFalse);
    expect(cancelled, [7]);
    expect(bytes, everyElement(0));
  });

  test('22 - Early cleanup failure cancels bound owner', () async {
    final bytes = signature();

    gate.acceptAfterCleanup(success(7, bytes), () => false);

    expect(gate.isCompleted, isFalse);

    ready();

    expect((await gate.result).error, 'NATIVE_CLEANUP_FAILED');
    expect(cancelled, [7]);
    expect(bytes, everyElement(0));
  });

  test('23 - Cleanup failure with foreign ID cancels only owner', () async {
    ready();

    final bytes = signature();

    gate.acceptAfterCleanup(success(99, bytes), () => false);

    expect((await gate.result).error, 'OPERATION_ID_MISMATCH');
    expect(cancelled, [7]);
    expect(bytes, everyElement(0));
  });

  test('24 - Callback processing failure cancels owner', () async {
    ready();

    gate.accept(
      const NativeSecureResult(operationId: 7, error: 'NATIVE_CALLBACK_FAILED'),
    );

    expect((await gate.result).succeeded, isFalse);
    expect(cancelled, [7]);
  });

  test('25 - Late cleanup failure cannot replace terminal result', () async {
    ready();

    gate.fail('NATIVE_CALLBACK_TIMEOUT');

    final bytes = signature();

    gate.acceptAfterCleanup(success(7, bytes), () => false);

    expect((await gate.result).error, 'NATIVE_CALLBACK_TIMEOUT');
    expect(cancelled, [7]);
    expect(bytes, everyElement(0));
  });

  test(
    '26 - Native rejection does not cancel an unrelated operation',
    () async {
      ready(0);

      gate.accept(
        const NativeSecureResult(operationId: 0, error: 'BIOMETRIC_BUSY'),
      );

      expect((await gate.result).error, 'BIOMETRIC_BUSY');
      expect(cancelled, isEmpty);
    },
  );
}
