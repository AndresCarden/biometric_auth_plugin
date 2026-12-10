#
# To learn more about a Podspec see http://guides.cocoapods.org/syntax/podspec.html.
# Run `pod lib lint biometric_auth_plugin.podspec` to validate before publishing.
#
Pod::Spec.new do |s|
  s.name             = 'biometric_auth_plugin'
  s.version          = '0.1.0'
  s.summary          = 'Native secure biometric authentication for Flutter.'
  s.description      = <<-DESC
Protected biometric keys and native ECDSA authentication.
                       DESC
  s.homepage         = 'https://github.com/AndresCarden/biometric_auth_plugin'
  s.license          = { :file => '../LICENSE' }
  s.author           = { 'Your Company' => 'email@example.com' }
  s.source           = { :path => '.' }
  s.source_files = 'Classes/**/*.{h,m,c,swift}'
  s.dependency 'Flutter'
  s.platform = :ios, '15.0'

  # Flutter.framework does not contain a i386 slice.
  s.pod_target_xcconfig = { 'DEFINES_MODULE' => 'YES', 'EXCLUDED_ARCHS[sdk=iphonesimulator*]' => 'i386' }
  s.swift_version = '5.0'

  # If your plugin requires a privacy manifest, for example if it uses any
  # required reason APIs, update the PrivacyInfo.xcprivacy file to describe your
  # plugin's privacy impact, and then uncomment this line. For more information,
  # see https://developer.apple.com/documentation/bundleresources/privacy_manifest_files
  # s.resource_bundles = {'biometric_auth_plugin_privacy' => ['Resources/PrivacyInfo.xcprivacy']}

  s.requires_arc = true

  # Native interoperability configuration
  s.pod_target_xcconfig = (s.attributes_hash["pod_target_xcconfig"] || {}).merge({
    'HEADER_SEARCH_PATHS' => '$(inherited) "${PODS_TARGET_SRCROOT}/Classes/NativeInterop" "${PODS_TARGET_SRCROOT}/Classes/NativeInterop/crypto" "${PODS_TARGET_SRCROOT}/Classes/NativeInterop/controller" "${PODS_TARGET_SRCROOT}/Classes/NativeInterop/operations" "${PODS_TARGET_SRCROOT}/Classes/NativeInterop/bridge"',
    'OTHER_LDFLAGS' => '$(inherited) -Wl,-u,__1xjdwgn_wrapBlockingBlock_16zy7dg -Wl,-u,__1xjdwgn_wrapBlockingBlock_1a235g -Wl,-u,__1xjdwgn_wrapBlockingBlock_hk7n97 -Wl,-u,__1xjdwgn_wrapListenerBlock_16zy7dg -Wl,-u,__1xjdwgn_wrapListenerBlock_1a235g -Wl,-u,__1xjdwgn_wrapListenerBlock_hk7n97',
    'CLANG_ENABLE_OBJC_ARC' => 'YES'
  })

  s.user_target_xcconfig = (s.attributes_hash["user_target_xcconfig"] || {}).merge({
    'OTHER_LDFLAGS' => '$(inherited) -Wl,-u,__1xjdwgn_wrapBlockingBlock_16zy7dg -Wl,-u,__1xjdwgn_wrapBlockingBlock_1a235g -Wl,-u,__1xjdwgn_wrapBlockingBlock_hk7n97 -Wl,-u,__1xjdwgn_wrapListenerBlock_16zy7dg -Wl,-u,__1xjdwgn_wrapListenerBlock_1a235g -Wl,-u,__1xjdwgn_wrapListenerBlock_hk7n97'
  })


  s.frameworks = 'Security', 'LocalAuthentication', 'Foundation', 'UIKit'

end
