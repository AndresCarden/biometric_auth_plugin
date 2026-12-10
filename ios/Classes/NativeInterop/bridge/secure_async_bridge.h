#import <Foundation/Foundation.h>
#import "secure_biometric_controller.h"

NS_ASSUME_NONNULL_BEGIN

typedef void (^SecureStartCompletion)(
    uint64_t operationId,
    NSString * _Nullable error
);

typedef void (^SecureBooleanCompletion)(
    BOOL value,
    NSString * _Nullable error
);

@interface SecureAsyncBridge : NSObject

+ (void)queryBusy:(SecureBooleanCompletion)completion;

+ (void)cancelOperation:(uint64_t)operationId
             completion:(SecureBooleanCompletion)completion;

+ (void)authenticateAndSign:(NSData *)challenge
                      keyId:(NSString *)keyId
                     reason:(NSString *)reason
                    started:(SecureStartCompletion)started
                 completion:(SecureBiometricCompletion)completion;

@end

NS_ASSUME_NONNULL_END
