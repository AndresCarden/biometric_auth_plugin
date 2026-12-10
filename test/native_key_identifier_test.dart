import 'package:flutter_test/flutter_test.dart';
import 'package:biometric_auth_plugin/src/native/native_key_identifier.dart';

void main() {
  group('NativeKeyIdentifier', () {
    test('produces exactly 48 lowercase hex characters', () {
      final id = NativeKeyIdentifier.derive('customer-123');

      expect(id.length, 48);
      expect(id, matches(RegExp(r'^[0-9a-f]{48}$')));
    });

    test('same identifier produces same native key', () {
      expect(
        NativeKeyIdentifier.derive('customer-123'),
        NativeKeyIdentifier.derive('customer-123'),
      );
    });

    test('different users produce different identifiers', () {
      expect(
        NativeKeyIdentifier.derive('customer-123'),
        isNot(NativeKeyIdentifier.derive('customer-456')),
      );
    });

    test('preserves case distinctions', () {
      expect(
        NativeKeyIdentifier.derive('Customer'),
        isNot(NativeKeyIdentifier.derive('customer')),
      );
    });

    test('preserves whitespace distinctions', () {
      expect(
        NativeKeyIdentifier.derive('customer'),
        isNot(NativeKeyIdentifier.derive(' customer ')),
      );
    });

    test('rejects empty identifier', () {
      expect(() => NativeKeyIdentifier.derive(''), throwsArgumentError);
    });

    test('rejects whitespace identifier', () {
      expect(() => NativeKeyIdentifier.derive('   '), throwsArgumentError);
    });

    test('supports existing application identifier formats', () {
      final identifiers = [
        'enel_bio_A1B2C3_abc-123',
        'customer@example.com',
        'account:123456',
        'usuario-ñ',
        '123456789',
      ];

      for (final identifier in identifiers) {
        expect(
          NativeKeyIdentifier.derive(identifier),
          matches(RegExp(r'^[0-9a-f]{48}$')),
        );
      }
    });

    test('1000 generated identifiers have no sample collisions', () {
      final identifiers = List.generate(
        1000,
        (i) => NativeKeyIdentifier.derive('test-user-$i'),
      );

      expect(identifiers.toSet().length, 1000);
    });
  });
}
