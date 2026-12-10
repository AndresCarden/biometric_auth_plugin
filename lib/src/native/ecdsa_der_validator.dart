abstract final class EcdsaDerValidator {
  static final BigInt _order = BigInt.parse(
    'FFFFFFFF00000000FFFFFFFFFFFFFFFF'
    'BCE6FAADA7179E84F3B9CAC2FC632551',
    radix: 16,
  );

  static bool isValid(List<int>? der) {
    if (der == null || der.length < 8 || der.length > 72) {
      return false;
    }

    if (der.any((byte) => byte < 0 || byte > 255)) {
      return false;
    }

    if (der[0] != 0x30 || der[1] != der.length - 2) {
      return false;
    }

    final offset = _readScalar(der, 2);

    if (offset < 0) {
      return false;
    }

    return _readScalar(der, offset) == der.length;
  }

  static int _readScalar(List<int> der, int offset) {
    if (offset < 0 || offset > der.length - 2 || der[offset] != 0x02) {
      return -1;
    }

    final length = der[offset + 1];
    final start = offset + 2;

    if (length < 1 || length > 33 || length > der.length - start) {
      return -1;
    }

    final first = der[start];

    if ((first & 0x80) != 0) {
      return -1;
    }

    if (length > 1 && first == 0 && (der[start + 1] & 0x80) == 0) {
      return -1;
    }

    var value = BigInt.zero;

    for (var index = start; index < start + length; index++) {
      value = (value << 8) | BigInt.from(der[index]);
    }

    if (value <= BigInt.zero || value >= _order) {
      return -1;
    }

    return start + length;
  }
}
