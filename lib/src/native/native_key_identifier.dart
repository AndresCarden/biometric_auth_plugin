import 'dart:convert';

import 'package:crypto/crypto.dart';

abstract final class NativeKeyIdentifier {
  static const String _domain = 'biometric_auth_plugin:protected-key:v1:';

  static String derive(String keyId) {
    if (keyId.trim().isEmpty) {
      throw ArgumentError('A non-empty key identifier is required.');
    }

    final digest = sha256.convert(utf8.encode('$_domain$keyId'));

    return digest.toString().substring(0, 48);
  }
}
