import 'dart:convert';
import 'dart:math';

import 'package:biometric_auth_plugin/biometric_auth_plugin.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

void main() {
  runApp(const SecureBiometricsDemo());
}

class SecureBiometricsDemo extends StatelessWidget {
  const SecureBiometricsDemo({super.key});

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      debugShowCheckedModeBanner: false,
      title: 'Secure Biometrics',
      theme: ThemeData(
        colorSchemeSeed: Colors.indigo,
        useMaterial3: true,
      ),
      home: const SecureBiometricsPage(),
    );
  }
}

class SecureBiometricsPage extends StatefulWidget {
  const SecureBiometricsPage({super.key});

  @override
  State<SecureBiometricsPage> createState() => _SecureBiometricsPageState();
}

class _SecureBiometricsPageState extends State<SecureBiometricsPage> {
  static const _keyId = 'biometric-plugin-demo-v1';

  bool _busy = false;
  String _status = 'Ready';
  String? _publicKey;
  String? _signature;
  String? _signedChallenge;

  Future<void> _execute(
    String operation,
    Future<void> Function() action,
  ) async {
    if (_busy) return;

    setState(() {
      _busy = true;
      _status = '$operation: running';
      _signature = null;
      _signedChallenge = null;
    });

    try {
      await action();

      if (!mounted) return;

      setState(() {
        _status = '$operation: completed';
      });
    } on PlatformException catch (error) {
      if (!mounted) return;

      setState(() {
        _status = '$operation: ${error.code}'
            '${error.message == null ? "" : "\n${error.message}"}';
      });
    } catch (_) {
      if (!mounted) return;

      setState(() {
        _status = '$operation: failed';
      });
    } finally {
      if (mounted) {
        setState(() {
          _busy = false;
        });
      }
    }
  }

  Future<void> _createKey() async {
    await SecureBiometrics.createProtectedKey(_keyId);

    if (!mounted) return;

    setState(() {
      _publicKey = null;
    });
  }

  Future<void> _readKey() async {
    final key = await SecureBiometrics.getPublicKey(
      _keyId,
    );

    if (!mounted) return;

    setState(() {
      _publicKey = key;
    });
  }

  Future<void> _sign() async {
    final random = Random.secure();

    final challenge = List<int>.generate(
      32,
      (_) => random.nextInt(256),
    );

    try {
      final publicKey = await SecureBiometrics.getPublicKey(
        _keyId,
      );

      final encodedChallenge = base64Encode(challenge);
      final signature = await SecureBiometrics.signChallenge(
        keyId: _keyId,
        challenge: encodedChallenge,
      );

      if (!mounted) return;

      setState(() {
        _publicKey = publicKey;
        _signature = signature;
        _signedChallenge = encodedChallenge;
      });
    } finally {
      challenge.fillRange(0, challenge.length, 0);
    }
  }

  Future<void> _copyVerificationData() async {
    final publicKey = _publicKey;
    final challenge = _signedChallenge;
    final signature = _signature;

    if (_busy || publicKey == null || challenge == null || signature == null) {
      return;
    }

    final payload = jsonEncode({
      'publicKey': publicKey,
      'challenge': challenge,
      'signature': signature,
    });

    try {
      await Clipboard.setData(
        ClipboardData(text: payload),
      );

      if (!mounted) return;

      ScaffoldMessenger.of(context).showSnackBar(
        const SnackBar(
          content: Text('Verification data copied'),
        ),
      );
    } catch (_) {
      if (!mounted) return;

      ScaffoldMessenger.of(context).showSnackBar(
        const SnackBar(
          content: Text('Unable to copy verification data'),
        ),
      );
    }
  }

  Future<void> _deleteKey() async {
    await SecureBiometrics.deleteProtectedKey(_keyId);

    if (!mounted) return;

    setState(() {
      _publicKey = null;
      _signature = null;
      _signedChallenge = null;
    });
  }

  Widget _action(
    String title,
    IconData icon,
    Future<void> Function() action,
  ) {
    return Padding(
      padding: const EdgeInsets.only(bottom: 12),
      child: FilledButton.tonalIcon(
        onPressed: _busy ? null : () => _execute(title, action),
        icon: Icon(icon),
        label: Text(title),
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(
        title: const Text('Secure Biometrics'),
      ),
      body: ListView(
        padding: const EdgeInsets.all(24),
        children: [
          Text(
            'Native biometric authentication',
            style: Theme.of(context).textTheme.headlineSmall,
          ),
          const SizedBox(height: 8),
          const Text(
            'ECDSA P-256 · Protected keys · JNI / FFI',
          ),
          const SizedBox(height: 24),
          _action(
            'Create protected key',
            Icons.key,
            _createKey,
          ),
          _action(
            'Read public key',
            Icons.vpn_key_outlined,
            _readKey,
          ),
          _action(
            'Authenticate and sign',
            Icons.fingerprint,
            _sign,
          ),
          _action(
            'Delete demo key',
            Icons.delete_outline,
            _deleteKey,
          ),
          _action(
            'Biometric settings',
            Icons.settings,
            SecureBiometrics.openBiometricEnrollment,
          ),
          const SizedBox(height: 16),
          if (_publicKey != null &&
              _signedChallenge != null &&
              _signature != null)
            Padding(
              padding: const EdgeInsets.only(bottom: 12),
              child: FilledButton.tonalIcon(
                onPressed: _busy ? null : _copyVerificationData,
                icon: const Icon(Icons.copy),
                label: const Text(
                  'Copy verification data',
                ),
              ),
            ),
          if (_busy) const LinearProgressIndicator(),
          const SizedBox(height: 16),
          Text(
            _status,
            style: Theme.of(context).textTheme.titleMedium,
          ),
          if (_publicKey != null) ...[
            const SizedBox(height: 24),
            const Text('Public key (SPKI / Base64)'),
            SelectableText(_publicKey!),
          ],
          if (_signedChallenge != null) ...[
            const SizedBox(height: 24),
            const Text('Original challenge (Base64)'),
            SelectableText(_signedChallenge!),
          ],
          if (_signature != null) ...[
            const SizedBox(height: 24),
            const Text('Signature (DER / Base64)'),
            SelectableText(_signature!),
          ],
          const SizedBox(height: 24),
          const Text(
            'Demo keys only. No production credentials. '
            'A signature must be verified against the '
            'original challenge by a trusted verifier.',
          ),
        ],
      ),
    );
  }
}
