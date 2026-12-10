#import <Foundation/Foundation.h>
#import <Security/Security.h>
#import <LocalAuthentication/LocalAuthentication.h>

NS_ASSUME_NONNULL_BEGIN

@interface SecureKeyProbe : NSObject

+ (BOOL)isValidKeyId:(NSString *)keyId;

+ (nullable NSData *)applicationTagForKeyId:
    (NSString *)keyId;

+ (nullable NSDictionary *)protectedKeyAttributesForKeyId:
    (NSString *)keyId
    error:(NSError * _Nullable * _Nullable)error;

+ (nullable NSData *)createProtectedKey:
    (NSString *)keyId
    error:(NSError * _Nullable * _Nullable)error;



+ (nullable NSData *)publicKeyForKeyId:
    (NSString *)keyId
    error:(NSError * _Nullable * _Nullable)error;

+ (NSInteger)keyStatusForKeyId:(NSString *)keyId;

+ (BOOL)deleteProtectedKey:
    (NSString *)keyId
    error:(NSError * _Nullable * _Nullable)error;

+ (nullable NSData *)spkiForUncompressedPoint:
    (NSData *)point;







@end

NS_ASSUME_NONNULL_END
