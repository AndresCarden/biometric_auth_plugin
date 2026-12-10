package com.example.biometric_auth_plugin

import android.os.Build
import androidx.annotation.NonNull
import io.flutter.embedding.engine.plugins.FlutterPlugin
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel

class BiometricAuthPlugin :
    FlutterPlugin,
    MethodChannel.MethodCallHandler {

    private var channel: MethodChannel? = null

    override fun onAttachedToEngine(
        @NonNull binding: FlutterPlugin.FlutterPluginBinding
    ) {
        channel = MethodChannel(
            binding.binaryMessenger,
            "biometric_auth_plugin"
        ).also {
            it.setMethodCallHandler(this)
        }
    }

    override fun onMethodCall(
        call: MethodCall,
        result: MethodChannel.Result
    ) {
        when (call.method) {
            "getPlatformVersion" -> {
                result.success("Android " + Build.VERSION.RELEASE)
            }

            "enableBackgroundAuthentication" -> {
                result.error(
                    "BACKGROUND_AUTH_UNSUPPORTED",
                    "Background biometric authentication is unsupported.",
                    null
                )
            }

            "authenticate" -> {
                result.error(
                    "SECURE_API_REQUIRED",
                    "Use SecureBiometrics.signChallenge.",
                    null
                )
            }

            "isBiometricAvailable",
            "getAvailableBiometricTypes",
            "checkBiometricChanges",
            "getBiometricStrengthLevel" -> {
                result.error(
                    "LEGACY_API_UNSUPPORTED",
                    "This legacy capability API is unsupported.",
                    null
                )
            }

            else -> result.notImplemented()
        }
    }

    override fun onDetachedFromEngine(
        @NonNull binding: FlutterPlugin.FlutterPluginBinding
    ) {
        channel?.setMethodCallHandler(null)
        channel = null
    }
}
