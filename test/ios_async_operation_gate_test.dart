import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';

import 'package:biometric_auth_plugin/src/native/ios/ios_async_operation_gate.dart';
import 'package:biometric_auth_plugin/src/native/native_callback_gate.dart';

Uint8List validSignature() {
  return Uint8List.fromList([0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01]);
}

NativeSecureResult success(int id, Uint8List signature) {
  return NativeSecureResult(operationId: id, signature: signature);
}

NativeSecureResult rejection() {
  return const NativeSecureResult(
    operationId: 0,
    error: 'SECURE_ENCLAVE_HARDWARE_REQUIRED',
    nativeCode: -1,
  );
}

Future<void> drain() {
  return Future<void>.delayed(Duration.zero);
}

void main() {
  late List<int> cancellations;
  late IosAsyncOperationGate gate;

  setUp(() {
    cancellations = <int>[];

    gate = IosAsyncOperationGate(
      cancel: (id) async {
        cancellations.add(id);
        return true;
      },
    );
  });

  tearDown(() {
    gate.cancel();
  });

  test('01 startup before terminal', () async {
    gate.onStarted(7, null);
    gate.onTerminal(success(7, validSignature()));

    expect((await gate.result).succeeded, isTrue);
    expect(cancellations, isEmpty);
  });

  test('02 terminal before startup', () async {
    gate.onTerminal(success(7, validSignature()));

    expect(gate.isCompleted, isFalse);

    gate.onStarted(7, null);

    expect((await gate.result).succeeded, isTrue);
  });

  test('03 native rejection after startup', () async {
    gate.onStarted(0, null);
    gate.onTerminal(rejection());

    final result = await gate.result;

    expect(result.succeeded, isFalse);
    expect(result.operationId, 0);
    expect(result.nativeCode, -1);
    expect(cancellations, isEmpty);
  });

  test('04 rejection before startup', () async {
    gate.onTerminal(rejection());
    expect(gate.isCompleted, isFalse);

    gate.onStarted(0, null);

    expect((await gate.result).error, 'SECURE_ENCLAVE_HARDWARE_REQUIRED');
  });

  test('05 startup error without terminal callback', () async {
    gate.onStarted(0, 'NATIVE_BRIDGE_FAULT');

    expect((await gate.result).error, 'NATIVE_BRIDGE_FAULT');
    expect(cancellations, isEmpty);
  });

  test('06 startup error discards pending signature', () async {
    final bytes = validSignature();

    gate.onTerminal(success(7, bytes));
    gate.onStarted(0, 'NATIVE_INPUT_COPY_FAILED');

    expect((await gate.result).succeeded, isFalse);
    expect(bytes, everyElement(0));
  });

  test('07 mismatched terminal identifier', () async {
    final bytes = validSignature();

    gate.onStarted(7, null);
    gate.onTerminal(success(8, bytes));

    expect((await gate.result).error, 'OPERATION_ID_MISMATCH');
    expect(bytes, everyElement(0));
    expect(cancellations, [7]);
  });

  test('08 mismatched pending identifier', () async {
    final bytes = validSignature();

    gate.onTerminal(success(8, bytes));
    gate.onStarted(7, null);

    expect((await gate.result).error, 'OPERATION_ID_MISMATCH');
    expect(bytes, everyElement(0));
    expect(cancellations, [7]);
  });

  test('09 duplicate terminal before startup', () async {
    final first = validSignature();
    final second = validSignature();

    gate.onTerminal(success(7, first));
    gate.onTerminal(success(7, second));
    gate.onStarted(7, null);

    expect((await gate.result).error, 'DUPLICATE_NATIVE_CALLBACK');

    expect(first, everyElement(0));
    expect(second, everyElement(0));
    expect(cancellations, [7]);
  });

  test('10 duplicate startup', () async {
    gate.onStarted(7, null);
    gate.onStarted(7, null);

    expect((await gate.result).error, 'DUPLICATE_NATIVE_START');
    expect(gate.protocolFault, isTrue);
    expect(cancellations, [7]);
  });

  test('11 foreign duplicate startup is not cancelled', () async {
    gate.onStarted(7, null);
    gate.onStarted(99, null);

    expect((await gate.result).succeeded, isFalse);
    expect(cancellations, [7]);
  });

  test('12 invalid negative startup identifier', () async {
    gate.onStarted(-1, null);

    expect((await gate.result).error, 'INVALID_NATIVE_START');
    expect(gate.protocolFault, isTrue);
    expect(cancellations, isEmpty);
  });

  test('13 contradictory startup identifier and error', () async {
    gate.onStarted(7, 'NATIVE_BRIDGE_EXCEPTION');

    expect((await gate.result).error, 'INVALID_NATIVE_START');
    expect(gate.protocolFault, isTrue);
    expect(cancellations, isEmpty);
  });

  test('14 empty startup error is rejected', () async {
    gate.onStarted(0, '');

    expect((await gate.result).error, 'NATIVE_START_FAILED');
  });

  test('15 invalid DER is discarded', () async {
    final bytes = Uint8List.fromList([1, 2, 3]);

    gate.onStarted(7, null);
    gate.onTerminal(success(7, bytes));

    expect((await gate.result).error, 'INVALID_NATIVE_SIGNATURE');
    expect(bytes, everyElement(0));
    expect(cancellations, [7]);
  });

  test('16 identifier zero cannot authorize signature', () async {
    final bytes = validSignature();

    gate.onStarted(0, null);
    gate.onTerminal(success(0, bytes));

    expect((await gate.result).succeeded, isFalse);
    expect(bytes, everyElement(0));
  });

  test('17 cancellation after startup', () async {
    gate.onStarted(7, null);
    gate.cancel();

    expect((await gate.result).error, 'NATIVE_OPERATION_CANCELLED');

    expect(cancellations, [7]);
  });

  test('18 cancellation before startup', () async {
    gate.cancel();

    expect((await gate.result).succeeded, isFalse);
    expect(cancellations, isEmpty);

    gate.onStarted(7, null);

    expect(cancellations, [7]);
  });

  test('19 late startup zero does not cancel', () async {
    gate.cancel();
    gate.onStarted(0, null);

    expect(cancellations, isEmpty);
  });

  test('20 late terminal signature is discarded', () async {
    final bytes = validSignature();

    gate.onStarted(7, null);
    gate.cancel();
    gate.onTerminal(success(7, bytes));

    expect((await gate.result).succeeded, isFalse);
    expect(bytes, everyElement(0));
  });

  test('21 repeated cancellation remains scoped', () async {
    gate.onStarted(7, null);

    gate.cancel();
    gate.cancel();
    gate.cancel();

    expect(cancellations, [7]);
  });

  test('22 startup invocation failure', () async {
    gate.abortStartup();

    expect((await gate.result).error, 'NATIVE_START_FAILED');
  });

  test('23 startup invocation failure with late identifier', () async {
    gate.abortStartup();
    gate.onStarted(7, null);

    expect((await gate.result).succeeded, isFalse);
    expect(cancellations, [7]);
  });

  test('24 timeout before startup', () async {
    gate.cancel();

    gate = IosAsyncOperationGate(
      timeout: const Duration(milliseconds: 20),
      cancel: (id) async {
        cancellations.add(id);
        return true;
      },
    );

    expect((await gate.result).error, 'NATIVE_OPERATION_TIMEOUT');

    gate.onStarted(7, null);

    expect(cancellations, [7]);
  });

  test('25 timeout after startup', () async {
    gate.cancel();

    gate = IosAsyncOperationGate(
      timeout: const Duration(milliseconds: 20),
      cancel: (id) async {
        cancellations.add(id);
        return true;
      },
    );

    gate.onStarted(7, null);

    expect((await gate.result).error, 'NATIVE_OPERATION_TIMEOUT');

    expect(cancellations, [7]);
  });

  test('26 timeout discards pending signature', () async {
    gate.cancel();

    gate = IosAsyncOperationGate(
      timeout: const Duration(milliseconds: 20),
      cancel: (id) async => true,
    );

    final bytes = validSignature();

    gate.onTerminal(success(7, bytes));

    expect((await gate.result).error, 'NATIVE_OPERATION_TIMEOUT');

    expect(bytes, everyElement(0));
  });

  test('27 asynchronous cancellation failure', () async {
    gate.cancel();

    gate = IosAsyncOperationGate(cancel: (id) async => false);

    gate.onStarted(7, null);
    gate.cancel();

    await gate.result;
    await drain();

    expect(gate.cancellationFailed, isTrue);
  });

  test('28 asynchronous cancellation exception', () async {
    gate.cancel();

    gate = IosAsyncOperationGate(
      cancel: (id) async {
        throw StateError('NATIVE_CANCEL_FAILED');
      },
    );

    gate.onStarted(7, null);
    gate.cancel();

    await gate.result;
    await drain();

    expect(gate.cancellationFailed, isTrue);
  });

  test('29 cleanup failure cannot authorize signature', () async {
    final bytes = validSignature();

    gate.onStarted(7, null);

    gate.onTerminal(
      NativeSecureResult(
        operationId: 7,
        signature: bytes,
        error: 'NATIVE_CLEANUP_FAILED',
      ),
    );

    expect((await gate.result).succeeded, isFalse);
    expect(bytes, everyElement(0));
    expect(cancellations, [7]);
  });

  test('30 completed signature remains independent of late copy', () async {
    final accepted = validSignature();
    final late = validSignature();

    gate.onStarted(7, null);
    gate.onTerminal(success(7, accepted));

    final result = await gate.result;

    gate.onTerminal(success(7, late));

    expect(result.succeeded, isTrue);
    expect(late, everyElement(0));
    expect(accepted, isNot(everyElement(0)));
  });

  test('31 1000 independent asynchronous operations', () async {
    for (var id = 1; id <= 1000; id++) {
      final operation = IosAsyncOperationGate(cancel: (id) async => true);

      final bytes = validSignature();

      if (id.isEven) {
        operation.onTerminal(success(id, bytes));
        operation.onStarted(id, null);
      } else {
        operation.onStarted(id, null);
        operation.onTerminal(success(id, bytes));
      }

      final result = await operation.result;

      expect(result.succeeded, isTrue);
      expect(result.operationId, id);

      wipeSignature(result.signature);
    }

    print('ASYNC GATE SEQUENTIAL CYCLES: 1000 PASSED');
  });

  test('32 100 concurrent independent operations', () async {
    final operations = List.generate(
      100,
      (_) => IosAsyncOperationGate(cancel: (id) async => true),
    );

    for (var i = 0; i < operations.length; i++) {
      operations[i].onTerminal(success(i + 1, validSignature()));
    }

    for (var i = operations.length - 1; i >= 0; i--) {
      operations[i].onStarted(i + 1, null);
    }

    final results = await Future.wait(
      operations.map((operation) => operation.result),
    );

    for (var i = 0; i < results.length; i++) {
      expect(results[i].operationId, i + 1);
      expect(results[i].succeeded, isTrue);

      wipeSignature(results[i].signature);
    }

    print('ASYNC GATE CONCURRENT CYCLES: 100 PASSED');
  });
}
