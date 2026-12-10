import 'biometric_auth_plugin_platform_interface.dart';

export 'src/secure_biometrics.dart';

class BiometricAuthPlugin {
  Future<String?> getPlatformVersion() {
    return BiometricAuthPluginPlatform.instance.getPlatformVersion();
  }
}
