# Preserve native biometric classes accessed dynamically by JNIgen.
# R8 cannot infer these references from Dart AOT code.
# Preserve class names, method names, signatures and nested callbacks.
-keep class com.example.nativeinterop.biometric.** { *; }
