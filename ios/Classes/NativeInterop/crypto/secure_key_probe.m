#import "native_signing_internal.h"
#import "../operations/native_operation_lock.h"
#import "secure_key_probe.h"
#import "ecdsa_der_validator.h"
#import <TargetConditionals.h>

static NSString *const ProbeErrorDomain =
    @"biometric_auth_plugin.crypto_probe";

static void SetProbeError(
    NSError **error,
    NSInteger code,
    NSString *message
) {
    if (error != NULL) {
        *error = [NSError
            errorWithDomain:ProbeErrorDomain
            code:code
            userInfo:@{
                NSLocalizedDescriptionKey: message
            }];
    }
}

static void TransferError(
    NSError **error,
    CFErrorRef nativeError,
    NSInteger fallbackCode,
    NSString *fallbackMessage
) {
    if (nativeError != NULL) {
        NSError *value = CFBridgingRelease(nativeError);

        if (error != NULL) {
            *error = value;
        }
    } else {
        SetProbeError(
            error,
            fallbackCode,
            fallbackMessage
        );
    }
}


static NSMutableDictionary *KeyQuery(
    NSData *tag,
    LAContext *context
) {
    return [@{
        (__bridge id)kSecClass:
            (__bridge id)kSecClassKey,

        (__bridge id)kSecAttrKeyClass:
            (__bridge id)kSecAttrKeyClassPrivate,

        (__bridge id)kSecAttrKeyType:
            (__bridge id)kSecAttrKeyTypeECSECPrimeRandom,

        (__bridge id)kSecAttrApplicationTag:
            tag,

        (__bridge id)kSecAttrTokenID:
            (__bridge id)kSecAttrTokenIDSecureEnclave,

        (__bridge id)kSecUseAuthenticationContext:
            context
    } mutableCopy];
}

static OSStatus QueryKeyStatus(NSData *tag) {

    LAContext *context = [[LAContext alloc] init];

    context.interactionNotAllowed = YES;

    NSMutableDictionary *query = KeyQuery(tag, context);

    query[(__bridge id)kSecReturnAttributes] = @YES;

    query[(__bridge id)kSecMatchLimit] =
        (__bridge id)kSecMatchLimitOne;

    CFTypeRef result = NULL;

    OSStatus status = SecItemCopyMatching(
        (__bridge CFDictionaryRef)query,
        &result
    );

    if (result != NULL) {
        CFRelease(result);
    }

    [context invalidate];

    return status;
}

#if !TARGET_OS_SIMULATOR

// Retrieve identity metadata and the key reference from
// the same Keychain result. Never accept a missing tag,
// an unexpected reference type, or an ambiguous match.
static SecKeyRef CopyIdentityCheckedKey(
    NSData *tag,
    LAContext *context,
    NSError **error
) {
    if (tag == nil || context == nil) {
        SetProbeError(error, 1, @"INVALID_KEY_ID");
        return NULL;
    }

    NSMutableDictionary *query = KeyQuery(tag, context);

    query[(__bridge id)kSecReturnAttributes] = @YES;
    query[(__bridge id)kSecReturnRef] = @YES;

    query[(__bridge id)kSecMatchLimit] =
        (__bridge id)kSecMatchLimitAll;

    CFTypeRef matched = NULL;

    OSStatus status = SecItemCopyMatching(
        (__bridge CFDictionaryRef)query,
        &matched
    );

    @try {
        if (status != errSecSuccess || matched == NULL) {
            SetProbeError(
                error,
                status,
                @"PROTECTED_KEY_UNAVAILABLE"
            );
            return NULL;
        }

        if (CFGetTypeID(matched) != CFArrayGetTypeID()) {
            SetProbeError(
                error,
                13,
                @"INVALID_KEY_REFERENCE"
            );
            return NULL;
        }

        NSArray *items = (__bridge NSArray *)matched;

        if (items.count != 1) {
            SetProbeError(
                error,
                15,
                @"KEY_ID_MISMATCH"
            );
            return NULL;
        }

        id item = items.firstObject;

        if (![item isKindOfClass:[NSDictionary class]]) {
            SetProbeError(
                error,
                13,
                @"INVALID_KEY_REFERENCE"
            );
            return NULL;
        }

        NSDictionary *attributes = item;

        id actualTag =
            attributes[(__bridge id)kSecAttrApplicationTag];

        if (![actualTag isKindOfClass:[NSData class]] ||
            ![actualTag isEqualToData:tag]) {
            SetProbeError(
                error,
                15,
                @"KEY_ID_MISMATCH"
            );
            return NULL;
        }

        id reference =
            attributes[(__bridge id)kSecValueRef];

        if (reference == nil ||
            CFGetTypeID((__bridge CFTypeRef)reference) !=
                SecKeyGetTypeID()) {
            SetProbeError(
                error,
                13,
                @"INVALID_KEY_REFERENCE"
            );
            return NULL;
        }

        return (SecKeyRef)CFRetain(
            (__bridge CFTypeRef)reference
        );

    } @finally {
        if (matched != NULL) {
            CFRelease(matched);
        }
    }
}

static BOOL ValidateGeneratedKey(
    SecKeyRef key
) {
    if (key == NULL) {
        return NO;
    }

    NSDictionary *attributes = CFBridgingRelease(
        SecKeyCopyAttributes(key)
    );

    if (attributes == nil) {
        return NO;
    }

    BOOL validType = [
        attributes[(__bridge id)kSecAttrKeyType]
        isEqual:(__bridge id)kSecAttrKeyTypeECSECPrimeRandom
    ];

    BOOL validClass = [
        attributes[(__bridge id)kSecAttrKeyClass]
        isEqual:(__bridge id)kSecAttrKeyClassPrivate
    ];

    BOOL validSize = [
        attributes[(__bridge id)kSecAttrKeySizeInBits]
        isEqual:@256
    ];

    BOOL validToken = [
        attributes[(__bridge id)kSecAttrTokenID]
        isEqual:(__bridge id)kSecAttrTokenIDSecureEnclave
    ];

    BOOL signingSupported = SecKeyIsAlgorithmSupported(
        key,
        kSecKeyOperationTypeSign,
        kSecKeyAlgorithmECDSASignatureMessageX962SHA256
    );

    return validType &&
        validClass &&
        validSize &&
        validToken &&
        signingSupported;
}

static OSStatus RollbackGeneratedKey(
    SecKeyRef key
) {
    LAContext *context = [[LAContext alloc] init];

    context.interactionNotAllowed = YES;

    NSDictionary *query = @{
        (__bridge id)kSecClass:
            (__bridge id)kSecClassKey,

        (__bridge id)kSecValueRef:
            (__bridge id)key,

        (__bridge id)kSecUseAuthenticationContext:
            context
    };

    OSStatus status = SecItemDelete(
        (__bridge CFDictionaryRef)query
    );

    [context invalidate];

    return status;
}

#endif


@implementation SecureKeyProbe

+ (BOOL)isValidKeyId:(NSString *)keyId {

    if (keyId.length != 48) {
        return NO;
    }

    NSCharacterSet *allowed =
        [NSCharacterSet characterSetWithCharactersInString:
            @"0123456789abcdef"];

    return [keyId rangeOfCharacterFromSet:
        allowed.invertedSet].location == NSNotFound;
}

+ (NSData *)applicationTagForKeyId:(NSString *)keyId {

    if (![self isValidKeyId:keyId]) {
        return nil;
    }

    NSString *tag = [
        @"biometric_auth_plugin.probe."
        stringByAppendingString:keyId
    ];

    return [tag dataUsingEncoding:NSUTF8StringEncoding];
}

+ (NSDictionary *)protectedKeyAttributesForKeyId:
    (NSString *)keyId
    error:(NSError **)error {

    NSData *tag = [self applicationTagForKeyId:keyId];

    if (tag == nil) {
        SetProbeError(error, 1, @"INVALID_KEY_ID");
        return nil;
    }

    CFErrorRef nativeError = NULL;

    SecAccessControlRef accessControl =
        SecAccessControlCreateWithFlags(
            kCFAllocatorDefault,
            kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            kSecAccessControlPrivateKeyUsage |
                kSecAccessControlBiometryCurrentSet,
            &nativeError
        );

    if (accessControl == NULL) {
        TransferError(
            error,
            nativeError,
            2,
            @"ACCESS_CONTROL_CREATION_FAILED"
        );

        return nil;
    }

    id access = CFBridgingRelease(accessControl);

    if (nativeError != NULL) {
        CFRelease(nativeError);
    }

    return @{
        (__bridge id)kSecAttrKeyType:
            (__bridge id)kSecAttrKeyTypeECSECPrimeRandom,

        (__bridge id)kSecAttrKeySizeInBits:
            @256,

        (__bridge id)kSecAttrTokenID:
            (__bridge id)kSecAttrTokenIDSecureEnclave,

        (__bridge id)kSecPrivateKeyAttrs: @{
            (__bridge id)kSecAttrIsPermanent: @YES,

            (__bridge id)kSecAttrApplicationTag: tag,

            (__bridge id)kSecAttrAccessControl: access
        }
    };
}


+ (NSData *)spkiForUncompressedPoint:(NSData *)point {

    if (point.length != 65) {
        return nil;
    }

    const unsigned char *bytes = point.bytes;

    if (bytes == NULL || bytes[0] != 0x04) {
        return nil;
    }

    static const unsigned char prefix[] = {
        0x30, 0x59,
        0x30, 0x13,
        0x06, 0x07,
        0x2A, 0x86, 0x48, 0xCE,
        0x3D, 0x02, 0x01,
        0x06, 0x08,
        0x2A, 0x86, 0x48, 0xCE,
        0x3D, 0x03, 0x01, 0x07,
        0x03, 0x42, 0x00
    };

    NSMutableData *result = [
        NSMutableData dataWithBytes:prefix
        length:sizeof(prefix)
    ];

    [result appendData:point];

    if (result.length != 91) {
        return nil;
    }

    return [result copy];
}


+ (NSData *)publicKeyForKeyId:
    (NSString *)keyId
    error:(NSError **)error {
    if (!native_operation_try_acquire(NATIVE_OWNER_KEYS)) {

        SetProbeError(
            error,
            26,
            @"BIOMETRIC_BUSY"
        );

        return nil;
    }

    @try {


    NSData *tag = [self applicationTagForKeyId:keyId];

    if (tag == nil) {
        SetProbeError(error, 1, @"INVALID_KEY_ID");
        return nil;
    }

#if TARGET_OS_SIMULATOR

    SetProbeError(
        error,
        3,
        @"SECURE_ENCLAVE_HARDWARE_REQUIRED"
    );

    return nil;

#else

    @synchronized([SecureKeyProbe class]) {

        LAContext *context = [[LAContext alloc] init];

        context.interactionNotAllowed = YES;

        SecKeyRef privateKey = NULL;
        SecKeyRef publicKey = NULL;
        CFErrorRef exportError = NULL;

        @try {

            OSStatus status = QueryKeyStatus(tag);

            if (status == errSecItemNotFound) {
                SetProbeError(
                    error,
                    status,
                    @"KEY_NOT_FOUND"
                );
                return nil;
            }

            if (status != errSecSuccess) {
                SetProbeError(
                    error,
                    status,
                    @"PROTECTED_KEY_UNAVAILABLE"
                );
                return nil;
            }

            privateKey = CopyIdentityCheckedKey(
                tag,
                context,
                error
            );

            if (privateKey == NULL) {
                return nil;
            }

            if (!ValidateGeneratedKey(privateKey)) {

                SetProbeError(
                    error,
                    14,
                    @"KEY_POLICY_REJECTED"
                );

                return nil;
            }

            publicKey = SecKeyCopyPublicKey(privateKey);

            if (publicKey == NULL) {

                SetProbeError(
                    error,
                    16,
                    @"PUBLIC_KEY_UNAVAILABLE"
                );

                return nil;
            }

            NSData *point = CFBridgingRelease(
                SecKeyCopyExternalRepresentation(
                    publicKey,
                    &exportError
                )
            );

            NSData *spki = [
                self spkiForUncompressedPoint:point
            ];

            if (spki == nil) {

                SetProbeError(
                    error,
                    24,
                    @"INVALID_PUBLIC_KEY"
                );
            }

            return spki;

        } @catch (NSException *exception) {

            (void)exception;

            SetProbeError(
                error,
                25,
                @"PUBLIC_KEY_EXPORT_FAILED"
            );

            return nil;

        } @finally {

            if (privateKey != NULL) {
                CFRelease(privateKey);
            }

            if (publicKey != NULL) {
                CFRelease(publicKey);
            }

            if (exportError != NULL) {
                CFRelease(exportError);
            }

            [context invalidate];
        }
    }

#endif
    } @finally {
        native_operation_release(NATIVE_OWNER_KEYS);
    }

}

+ (NSInteger)keyStatusForKeyId:(NSString *)keyId {
    if (!native_operation_try_acquire(NATIVE_OWNER_KEYS)) {

        return errSecInteractionNotAllowed;
    }

    @try {


    NSData *tag = [self applicationTagForKeyId:keyId];

    if (tag == nil) {
        return errSecParam;
    }

    @synchronized([SecureKeyProbe class]) {
        return QueryKeyStatus(tag);
    }
    } @finally {
        native_operation_release(NATIVE_OWNER_KEYS);
    }

}

+ (BOOL)deleteProtectedKey:
    (NSString *)keyId
    error:(NSError **)error {
    if (!native_operation_try_acquire(NATIVE_OWNER_KEYS)) {

        SetProbeError(
            error,
            26,
            @"BIOMETRIC_BUSY"
        );

        return NO;
    }

    @try {


    NSData *tag = [self applicationTagForKeyId:keyId];

    if (tag == nil) {
        SetProbeError(error, 1, @"INVALID_KEY_ID");
        return NO;
    }

    @synchronized([SecureKeyProbe class]) {

        OSStatus before = QueryKeyStatus(tag);

        if (before == errSecItemNotFound) {
            return YES;
        }

        if (before != errSecSuccess) {
            SetProbeError(
                error,
                before,
                @"KEY_STATUS_UNAVAILABLE"
            );

            return NO;
        }

        LAContext *context = [[LAContext alloc] init];

        context.interactionNotAllowed = YES;

        NSDictionary *query = KeyQuery(tag, context);

        OSStatus status = SecItemDelete(
            (__bridge CFDictionaryRef)query
        );

        [context invalidate];

        if (status != errSecSuccess &&
            status != errSecItemNotFound) {

            SetProbeError(
                error,
                status,
                @"KEY_DELETION_FAILED"
            );

            return NO;
        }

        OSStatus after = QueryKeyStatus(tag);

        if (after != errSecItemNotFound) {

            SetProbeError(
                error,
                5,
                @"KEY_DELETION_NOT_CONFIRMED"
            );

            return NO;
        }

        return YES;
    }
    } @finally {
        native_operation_release(NATIVE_OWNER_KEYS);
    }

}

+ (NSData *)createProtectedKey:
    (NSString *)keyId
    error:(NSError **)error {
    if (!native_operation_try_acquire(NATIVE_OWNER_KEYS)) {

        SetProbeError(
            error,
            26,
            @"BIOMETRIC_BUSY"
        );

        return nil;
    }

    @try {


    if (![self isValidKeyId:keyId]) {
        SetProbeError(error, 1, @"INVALID_KEY_ID");
        return nil;
    }

#if TARGET_OS_SIMULATOR

    SetProbeError(
        error,
        3,
        @"SECURE_ENCLAVE_HARDWARE_REQUIRED"
    );

    return nil;

#else

    @synchronized([SecureKeyProbe class]) {

        NSData *tag = [
            self applicationTagForKeyId:keyId
        ];

        OSStatus existing = QueryKeyStatus(tag);

        if (existing == errSecSuccess) {

            SetProbeError(
                error,
                errSecDuplicateItem,
                @"KEY_ALREADY_EXISTS"
            );

            return nil;
        }

        if (existing != errSecItemNotFound) {

            SetProbeError(
                error,
                existing,
                @"KEY_STATUS_UNAVAILABLE"
            );

            return nil;
        }

        LAContext *context = [[LAContext alloc] init];

        NSError *biometryError = nil;

        BOOL available = [
            context canEvaluatePolicy:
                LAPolicyDeviceOwnerAuthenticationWithBiometrics
            error:&biometryError
        ];

        [context invalidate];

        if (!available) {

            SetProbeError(
                error,
                6,
                @"BIOMETRY_UNAVAILABLE"
            );

            return nil;
        }

        NSDictionary *attributes = [
            self protectedKeyAttributesForKeyId:keyId
            error:error
        ];

        if (attributes == nil) {
            return nil;
        }

        CFErrorRef nativeError = NULL;

        SecKeyRef privateKey = SecKeyCreateRandomKey(
            (__bridge CFDictionaryRef)attributes,
            &nativeError
        );

        if (privateKey == NULL) {

            TransferError(
                error,
                nativeError,
                7,
                @"KEY_CREATION_FAILED"
            );

            return nil;
        }

        if (nativeError != NULL) {
            CFRelease(nativeError);
        }

        NSData *spki = nil;

        if (ValidateGeneratedKey(privateKey)) {

            SecKeyRef publicKey =
                SecKeyCopyPublicKey(privateKey);

            if (publicKey != NULL) {

                CFErrorRef exportError = NULL;

                NSData *point = CFBridgingRelease(
                    SecKeyCopyExternalRepresentation(
                        publicKey,
                        &exportError
                    )
                );

                if (exportError != NULL) {
                    CFRelease(exportError);
                }

                if (point != nil) {
                    spki = [
                        self spkiForUncompressedPoint:point
                    ];
                }

                CFRelease(publicKey);
            }
        }

        if (spki == nil) {

            OSStatus rollback =
                RollbackGeneratedKey(privateKey);

            CFRelease(privateKey);

            OSStatus after = QueryKeyStatus(tag);

            if ((rollback != errSecSuccess &&
                 rollback != errSecItemNotFound) ||
                after != errSecItemNotFound) {

                SetProbeError(
                    error,
                    8,
                    @"KEY_ROLLBACK_NOT_CONFIRMED"
                );

            } else {

                SetProbeError(
                    error,
                    9,
                    @"KEY_VALIDATION_FAILED"
                );
            }

            return nil;
        }

        CFRelease(privateKey);

        return spki;
    }

#endif
    } @finally {
        native_operation_release(NATIVE_OWNER_KEYS);
    }

}



@end

NSData *NativeSignProtectedChallenge(
    NSData *challenge,
    NSString *keyId,
    NSString *reason,
    LAContext *context,
    NSError **error
) {

    if (!NativeConsumeSigningAuthorization()) {

        SetProbeError(
            error,
            27,
            @"SIGNING_NOT_AUTHORIZED"
        );

        return nil;
    }


    if (context == nil) {
        SetProbeError(
            error,
            23,
            @"INVALID_AUTHENTICATION_CONTEXT"
        );

        return nil;
    }


    if (![SecureKeyProbe isValidKeyId:keyId]) {
        SetProbeError(error, 1, @"INVALID_KEY_ID");
        return nil;
    }

    if (challenge == nil ||
        challenge.length < 32 ||
        challenge.length > 512) {

        SetProbeError(
            error,
            10,
            @"INVALID_CHALLENGE"
        );

        return nil;
    }

    if (reason == nil ||
        reason.length == 0 ||
        reason.length > 256) {

        SetProbeError(
            error,
            11,
            @"INVALID_AUTHENTICATION_REASON"
        );

        return nil;
    }

#if TARGET_OS_SIMULATOR

    SetProbeError(
        error,
        3,
        @"SECURE_ENCLAVE_HARDWARE_REQUIRED"
    );

    return nil;

#else

    if ([NSThread isMainThread]) {

        SetProbeError(
            error,
            12,
            @"SIGNING_WORKER_REQUIRED"
        );

        return nil;
    }

    NSData *tag = [
        SecureKeyProbe applicationTagForKeyId:keyId
    ];

    if (tag == nil) {

        SetProbeError(error, 1, @"INVALID_KEY_ID");

        return nil;
    }

    NSMutableData *ownedChallenge = [
        challenge mutableCopy
    ];




    SecKeyRef privateKey = NULL;
    SecKeyRef publicKey = NULL;

    CFDataRef nativeSignature = NULL;
    CFErrorRef signingError = NULL;
    CFErrorRef verificationError = NULL;

    NSData *result = nil;

    @try {

        NSError *availabilityError = nil;

        BOOL available = [
            context canEvaluatePolicy:
                LAPolicyDeviceOwnerAuthenticationWithBiometrics
            error:&availabilityError
        ];

        if (!available) {

            SetProbeError(
                error,
                6,
                @"BIOMETRY_UNAVAILABLE"
            );

            return nil;
        }

        if (!NativeSigningOperationIsCurrent()) {

            SetProbeError(
                error,
                27,
                @"SIGNING_NOT_AUTHORIZED"
            );

            return nil;
        }

        privateKey = CopyIdentityCheckedKey(
            tag,
            context,
            error
        );

        if (privateKey == NULL) {
            return nil;
        }

        if (!ValidateGeneratedKey(privateKey)) {

            SetProbeError(
                error,
                14,
                @"KEY_POLICY_REJECTED"
            );

            return nil;
        }

        publicKey = SecKeyCopyPublicKey(privateKey);

        if (publicKey == NULL) {

            SetProbeError(
                error,
                16,
                @"PUBLIC_KEY_UNAVAILABLE"
            );

            return nil;
        }

        SecKeyAlgorithm algorithm =
            kSecKeyAlgorithmECDSASignatureMessageX962SHA256;

        if (!SecKeyIsAlgorithmSupported(
                privateKey,
                kSecKeyOperationTypeSign,
                algorithm
            ) ||
            !SecKeyIsAlgorithmSupported(
                publicKey,
                kSecKeyOperationTypeVerify,
                algorithm
            )) {

            SetProbeError(
                error,
                17,
                @"UNSUPPORTED_SIGNATURE_ALGORITHM"
            );

            return nil;
        }

        if (!NativeSigningOperationIsCurrent()) {

            SetProbeError(
                error,
                27,
                @"SIGNING_NOT_AUTHORIZED"
            );

            return nil;
        }

        nativeSignature = SecKeyCreateSignature(
            privateKey,
            algorithm,
            (__bridge CFDataRef)ownedChallenge,
            &signingError
        );

        if (nativeSignature == NULL) {

            TransferError(
                error,
                signingError,
                18,
                @"BIOMETRIC_SIGNATURE_FAILED"
            );

            signingError = NULL;

            return nil;
        }

        CFIndex signatureLength =
            CFDataGetLength(nativeSignature);

        if (signatureLength < 8 ||
            signatureLength > 72) {

            SetProbeError(
                error,
                19,
                @"INVALID_SIGNATURE_LENGTH"
            );

            return nil;
        }


        if (!biometric_ecdsa_der_is_valid(
                CFDataGetBytePtr(nativeSignature),
                (size_t)signatureLength
            )) {

            SetProbeError(
                error,
                22,
                @"INVALID_NATIVE_SIGNATURE"
            );

            return nil;
        }

        BOOL verified = SecKeyVerifySignature(
            publicKey,
            algorithm,
            (__bridge CFDataRef)ownedChallenge,
            nativeSignature,
            &verificationError
        );

        if (!verified) {

            SetProbeError(
                error,
                20,
                @"SIGNATURE_VERIFICATION_FAILED"
            );

            return nil;
        }

        if (!NativeSigningOperationIsCurrent()) {

            SetProbeError(
                error,
                27,
                @"SIGNING_NOT_AUTHORIZED"
            );

            return nil;
        }

        result = [
            (__bridge NSData *)nativeSignature copy
        ];

    } @catch (NSException *exception) {

        (void)exception;

        SetProbeError(
            error,
            21,
            @"NATIVE_SIGNING_EXCEPTION"
        );

        result = nil;

    } @finally {



        if (ownedChallenge.length > 0) {

            [ownedChallenge resetBytesInRange:
                NSMakeRange(
                    0,
                    ownedChallenge.length
                )
            ];
        }

        if (privateKey != NULL) {
            CFRelease(privateKey);
        }

        if (publicKey != NULL) {
            CFRelease(publicKey);
        }

        if (nativeSignature != NULL) {
            CFRelease(nativeSignature);
        }

        if (signingError != NULL) {
            CFRelease(signingError);
        }

        if (verificationError != NULL) {
            CFRelease(verificationError);
        }
    }

    return result;

#endif
}
