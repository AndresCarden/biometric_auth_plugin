#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

typedef void (^SecureBiometricCompletion)(
    uint64_t operationId,
    NSData * _Nullable signature,
    NSString * _Nullable error,
    NSInteger nativeCode
);

@interface SecureBiometricController : NSObject

/*
 * Public operations require the main thread.
 * A rejected request returns zero.
 * Accepted requests complete asynchronously.
 */

+ (uint64_t)authenticateAndSign:
    (NSData *)challenge
    keyId:(NSString *)keyId
    reason:(NSString *)reason
    completion:(SecureBiometricCompletion)completion;

+ (BOOL)cancelOperation:(uint64_t)operationId;

+ (BOOL)isBusy;

@end

NS_ASSUME_NONNULL_END
