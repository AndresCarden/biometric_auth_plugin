#ifndef NATIVE_SIGNING_INTERNAL_H
#define NATIVE_SIGNING_INTERNAL_H

#import <Foundation/Foundation.h>
#import <LocalAuthentication/LocalAuthentication.h>

__attribute__((visibility("hidden")))
NSData * _Nullable NativeSignProtectedChallenge(
    NSData * _Nonnull challenge,
    NSString * _Nonnull keyId,
    NSString * _Nonnull reason,
    LAContext * _Nonnull context,
    NSError * _Nullable * _Nullable error
);

__attribute__((visibility("hidden")))
BOOL NativeConsumeSigningAuthorization(void);

__attribute__((visibility("hidden")))
BOOL NativeSigningOperationIsCurrent(void);

#endif
