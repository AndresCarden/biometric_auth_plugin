import Flutter
import UIKit

public class BiometricAuthPlugin: NSObject, FlutterPlugin {

    public static func register(
        with registrar: FlutterPluginRegistrar
    ) {
        let channel = FlutterMethodChannel(
            name: "biometric_auth_plugin",
            binaryMessenger: registrar.messenger()
        )

        let instance = BiometricAuthPlugin()

        registrar.addMethodCallDelegate(
            instance,
            channel: channel
        )
    }

    public func handle(
        _ call: FlutterMethodCall,
        result: @escaping FlutterResult
    ) {
        switch call.method {
        case "getPlatformVersion":
            result("iOS " + UIDevice.current.systemVersion)

        case "enableBackgroundAuthentication":
            result(FlutterError(
                code: "BACKGROUND_AUTH_UNSUPPORTED",
                message: "Background biometric authentication is unsupported.",
                details: nil
            ))

        case "authenticate":
            result(FlutterError(
                code: "SECURE_API_REQUIRED",
                message: "Use SecureBiometrics.signChallenge.",
                details: nil
            ))

        case "isBiometricAvailable",
             "getAvailableBiometricTypes",
             "checkBiometricChanges",
             "getBiometricStrengthLevel":
            result(FlutterError(
                code: "LEGACY_API_UNSUPPORTED",
                message: "This legacy capability API is unsupported.",
                details: nil
            ))

        default:
            result(FlutterMethodNotImplemented)
        }
    }
}
