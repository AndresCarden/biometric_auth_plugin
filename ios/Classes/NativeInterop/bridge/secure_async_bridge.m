#import "secure_async_bridge.h"
#import <mach/mach_time.h>

static uint64_t BridgeNowMilliseconds(void) {
    static mach_timebase_info_data_t info;
    static dispatch_once_t once;

    dispatch_once(&once, ^{
        mach_timebase_info(&info);
    });

    if (info.denom == 0) {
        return UINT64_MAX;
    }

    __uint128_t nanos =
        (__uint128_t)mach_continuous_time()
        * info.numer / info.denom;

    return (uint64_t)(nanos / 1000000);
}

static const uint64_t BridgeStartTimeoutMs = 5000;


static BOOL BridgeFault = NO;

@implementation SecureAsyncBridge

+ (void)queryBusy:(SecureBooleanCompletion)completion {

    if (completion == nil) {
        return;
    }

    dispatch_async(dispatch_get_main_queue(), ^{

        BOOL busy = YES;
        NSString *error = nil;

        @try {
            busy = BridgeFault ||
                [SecureBiometricController isBusy];
        }
        @catch (NSException *exception) {
            (void)exception;
            BridgeFault = YES;
            error = @"NATIVE_BRIDGE_EXCEPTION";
        }

        completion(busy, error);
    });
}

+ (void)cancelOperation:(uint64_t)operationId
             completion:(SecureBooleanCompletion)completion {

    if (completion == nil) {
        return;
    }

    dispatch_async(dispatch_get_main_queue(), ^{

        BOOL cancelled = NO;
        NSString *error = nil;

        @try {

            if (operationId != 0) {

                cancelled = [SecureBiometricController
                    cancelOperation:operationId];
            }

        }
        @catch (NSException *exception) {
            (void)exception;
            BridgeFault = YES;
            error = @"NATIVE_BRIDGE_EXCEPTION";
        }

        completion(cancelled, error);
    });
}

+ (void)authenticateAndSign:(NSData *)challenge
                      keyId:(NSString *)keyId
                     reason:(NSString *)reason
                    started:(SecureStartCompletion)started
                 completion:(SecureBiometricCompletion)completion {

    const uint64_t submittedAt = BridgeNowMilliseconds();

    if (started == nil || completion == nil) {
        return;
    }

    if (challenge == nil ||
        challenge.length < 32 ||
        challenge.length > 512 ||
        keyId == nil ||
        keyId.length != 48 ||
        reason == nil ||
        reason.length == 0 ||
        reason.length > 256) {

        dispatch_async(dispatch_get_main_queue(), ^{
            started(0, nil);
            completion(0, nil, @"INVALID_BRIDGE_INPUT", -1);
        });

        return;
    }

    __block NSMutableData *ownedChallenge = nil;
    NSString *ownedKeyId = nil;
    NSString *ownedReason = nil;

    @try {

        ownedChallenge = [challenge mutableCopy];
        ownedKeyId = [keyId copy];
        ownedReason = [reason copy];

    }
    @catch (NSException *exception) {

        (void)exception;

        if (ownedChallenge.length > 0) {
            [ownedChallenge resetBytesInRange:
                NSMakeRange(0, ownedChallenge.length)];
        }

        dispatch_async(dispatch_get_main_queue(), ^{
            started(0, @"NATIVE_INPUT_COPY_FAILED");
        });

        return;
    }

    dispatch_async(dispatch_get_main_queue(), ^{

        if (BridgeFault) {

            [ownedChallenge resetBytesInRange:
                NSMakeRange(0, ownedChallenge.length)];

            started(0, @"NATIVE_BRIDGE_FAULT");

            return;
        }

        uint64_t operationId = 0;
        NSString *startError = nil;

        @try {

            const uint64_t now = BridgeNowMilliseconds();

            if (submittedAt == UINT64_MAX ||
                now == UINT64_MAX ||
                now < submittedAt ||
                now - submittedAt >= BridgeStartTimeoutMs) {

                startError = @"NATIVE_START_TIMEOUT";

            } else {

                operationId = [SecureBiometricController
                authenticateAndSign:ownedChallenge
                keyId:ownedKeyId
                reason:ownedReason
                completion:completion];
            }

        }
        @catch (NSException *exception) {

            (void)exception;

            BridgeFault = YES;

            startError = @"NATIVE_BRIDGE_EXCEPTION";

        }
        @finally {

            [ownedChallenge resetBytesInRange:
                NSMakeRange(0, ownedChallenge.length)];

            ownedChallenge = nil;
        }

        started(operationId, startError);
    });
}

@end
