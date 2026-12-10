import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';

import 'package:biometric_auth_plugin/src/native/ecdsa_der_validator.dart';

List<int> decodeHex(String hex) {
  return [
    for (var index = 0; index < hex.length; index += 2)
      int.parse(hex.substring(index, index + 2), radix: 16),
  ];
}

void main() {
  final vectors = jsonDecode(
    File('test/fixtures/ecdsa_der_vectors.json').readAsStringSync(),
  ) as List<dynamic>;

  test('Null signature rejected', () {
    expect(EcdsaDerValidator.isValid(null), isFalse);
  });

  test('Negative byte rejected', () {
    expect(EcdsaDerValidator.isValid([48, 6, 2, 1, -1, 2, 1, 1]), isFalse);
  });

  test('Overflow byte rejected', () {
    expect(EcdsaDerValidator.isValid([48, 6, 2, 1, 256, 2, 1, 1]), isFalse);
  });

  for (final item in vectors) {
    final vector = item as Map<String, dynamic>;

    test(vector['name'] as String, () {
      expect(
        EcdsaDerValidator.isValid(decodeHex(vector['hex'] as String)),
        vector['valid'] as bool,
      );
    });
  }
}
