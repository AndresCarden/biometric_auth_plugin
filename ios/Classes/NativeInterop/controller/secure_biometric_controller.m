#import "native_signing_internal.h"
#import "../operations/native_operation_lock.h"
#import "secure_biometric_controller.h"
#import "secure_key_probe.h"
#import "operation_state.h"
#import "ecdsa_der_validator.h"

#import <UIKit/UIKit.h>
#import <LocalAuthentication/LocalAuthentication.h>
#import <mach/mach_time.h>
#import <TargetConditionals.h>
#include <stdatomic.h>

static const uint64_t OperationTimeoutMs = 60000;

static uint64_t MonotonicMilliseconds(void) {

    static mach_timebase_info_data_t info;
    static dispatch_once_t once;

    dispatch_once(&once, ^{
        mach_timebase_info(&info);
    });

    __uint128_t nanos =
        (__uint128_t)mach_continuous_time() *
        info.numer / info.denom;

    return (uint64_t)(nanos / 1000000);
}

static void RequireMainThread(void) {

    if (![NSThread isMainThread]) {

        [NSException raise:NSInternalInconsistencyException
            format:@"MAIN_THREAD_REQUIRED"];
    }
}

static BOOL ApplicationIsActive(void) {

    RequireMainThread();

    return UIApplication.sharedApplication.applicationState
        == UIApplicationStateActive;
}

@interface SecureBiometricSession : NSObject

@property(nonatomic) uint64_t operationId;

@property(nonatomic, strong) LAContext *context;

@property(nonatomic, strong, nullable)
    dispatch_source_t timer;

@property(nonatomic, copy, nullable)
    SecureBiometricCompletion completion;

@end

@implementation SecureBiometricSession
@end

static BioMachine Machine;

static SecureBiometricSession *ActiveSession;

static dispatch_queue_t WorkerQueue;

static BOOL CleanupFault = NO;

static BOOL Delivering = NO;

static BOOL OwnsSigningReservation = NO;

static _Thread_local bool SigningAuthorization = false;
static _Thread_local uint64_t SigningOperationId = 0;

static atomic_uint_fast64_t AuthorizedOperationId = 0;
static atomic_uint_fast64_t AuthorizedDeadline = 0;

BOOL NativeSigningOperationIsCurrent(void) {

    const uint64_t operationId = SigningOperationId;

    return operationId != 0 &&
        ![NSThread isMainThread] &&
        atomic_load(&AuthorizedOperationId) == operationId &&
        MonotonicMilliseconds() <
            atomic_load(&AuthorizedDeadline) &&
        native_operation_is_owned_by(
            NATIVE_OWNER_SIGNING
        );
}

BOOL NativeConsumeSigningAuthorization(void) {

    const bool authorized = SigningAuthorization;

    // Consume the authorization even on rejection.
    SigningAuthorization = false;

    return authorized &&
        NativeSigningOperationIsCurrent();
}


static void ReleaseSigningIfDrained(void) {

    RequireMainThread();

    if (!OwnsSigningReservation ||
        CleanupFault ||
        Delivering ||
        ActiveSession != nil ||
        bio_busy(&Machine)) {

        return;
    }

    if (!native_operation_release(
            NATIVE_OWNER_SIGNING
        )) {

        CleanupFault = YES;
        return;
    }

    OwnsSigningReservation = NO;
}


static id BackgroundObserver;

static id ActiveObserver;

static SecureBiometricSession *PendingSession;
static NSData *PendingSignature;

static void WorkerCompleted(
    SecureBiometricSession *session,
    NSData *signature,
    NSError *nativeError
);

static void FinishSession(
    SecureBiometricSession *session,
    NSData *signature,
    NSString *error,
    NSInteger nativeCode
);

static NSString *TerminalError(BioState state) {

    switch (state) {

        case BIO_CANCELLED:
            return @"BIOMETRIC_CANCELLED";

        case BIO_TIMED_OUT:
            return @"BIOMETRIC_TIMEOUT";

        case BIO_INTERRUPTED:
            return @"BIOMETRIC_INTERRUPTED";

        default:
            return @"BIOMETRIC_SIGNATURE_FAILED";
    }
}

static void InterruptActiveSession(void) {

    RequireMainThread();

    SecureBiometricSession *session = ActiveSession;

    if (session == nil) {
        return;
    }

    if (bio_interrupt(
            &Machine,
            session.operationId,
            MonotonicMilliseconds()
        )) {

        FinishSession(
            session,
            nil,
            TerminalError(Machine.state),
            -1
        );
    }
}

static void InitializeController(void) {

    RequireMainThread();

    static dispatch_once_t once;

    dispatch_once(&once, ^{

        bio_init(&Machine);

        WorkerQueue = dispatch_queue_create(
            "biometric_auth_plugin.crypto_worker",
            DISPATCH_QUEUE_SERIAL
        );

        NSNotificationCenter *center =
            NSNotificationCenter.defaultCenter;

        BackgroundObserver = [
            center addObserverForName:
                UIApplicationDidEnterBackgroundNotification
            object:nil
            queue:NSOperationQueue.mainQueue
            usingBlock:^(NSNotification *notification) {

                (void)notification;

                InterruptActiveSession();
            }
        ];

        ActiveObserver = [
            center addObserverForName:
                UIApplicationDidBecomeActiveNotification
            object:nil
            queue:NSOperationQueue.mainQueue
            usingBlock:^(NSNotification *notification) {

                (void)notification;

                SecureBiometricSession *session =
                    PendingSession;

                NSData *signature = PendingSignature;

                PendingSession = nil;
                PendingSignature = nil;

                if (session != nil) {
                    WorkerCompleted(
                        session,
                        signature,
                        nil
                    );
                }
            }
        ];
    });
}

static BOOL ControllerBusy(void) {

    return CleanupFault ||
        Delivering ||
        ActiveSession != nil ||
        bio_busy(&Machine);
}

static void Deliver(
    SecureBiometricCompletion completion,
    uint64_t operationId,
    NSData *signature,
    NSString *error,
    NSInteger nativeCode
) {

    if (completion == nil) {
        return;
    }

    BOOL previous = Delivering;

    Delivering = YES;

    @try {

        completion(
            operationId,
            signature,
            error,
            nativeCode
        );

    } @catch (NSException *exception) {

        (void)exception;

        CleanupFault = YES;

    } @finally {

        Delivering = previous;
    }
}

static uint64_t Reject(
    SecureBiometricCompletion completion,
    NSString *error
) {

    /*
     * Rejections are asynchronous to avoid callback
     * reentrancy before the caller receives its ID.
     */

    dispatch_async(dispatch_get_main_queue(), ^{

        Deliver(
            completion,
            0,
            nil,
            error,
            -1
        );
    });

    return 0;
}

static void FinishSession(
    SecureBiometricSession *session,
    NSData *signature,
    NSString *error,
    NSInteger nativeCode
) {

    RequireMainThread();

    if (session == nil ||
        ActiveSession != session ||
        Machine.active_id != 0 ||
        Machine.terminal_id != session.operationId) {

        return;
    }

    atomic_store(&AuthorizedOperationId, 0);
    atomic_store(&AuthorizedDeadline, 0);

    if (PendingSession == session) {

        PendingSession = nil;
        PendingSignature = nil;

        if (Machine.worker_id == session.operationId) {
            bio_worker_completed(
                &Machine,
                session.operationId,
                MonotonicMilliseconds(),
                false
            );
        }
    }

    SecureBiometricCompletion completion =
        session.completion;

    session.completion = nil;

    if (session.timer != nil) {

        dispatch_source_cancel(session.timer);

        session.timer = nil;
    }

    @try {

        [session.context invalidate];

    } @catch (NSException *exception) {

        (void)exception;

        CleanupFault = YES;

        signature = nil;

        error = @"NATIVE_CLEANUP_FAILED";

        nativeCode = -1;
    }

    /*
     * The state machine retains worker ownership
     * until the cryptographic worker has returned.
     */

    ActiveSession = nil;

    Deliver(
        completion,
        session.operationId,
        signature,
        error,
        nativeCode
    );

    ReleaseSigningIfDrained();
}

static void WorkerCompleted(
    SecureBiometricSession *session,
    NSData *signature,
    NSError *nativeError
) {

    RequireMainThread();

    uint64_t operationId = session.operationId;

    if (Machine.worker_id != operationId) {
        return;
    }

    uint64_t now = MonotonicMilliseconds();

    if (Machine.active_id != operationId) {

        bio_worker_completed(
            &Machine,
            operationId,
            now,
            false
        );

        ReleaseSigningIfDrained();

        return;
    }

    if (UIApplication.sharedApplication.applicationState
            == UIApplicationStateBackground) {

        bio_interrupt(
            &Machine,
            operationId,
            now
        );

        bio_worker_completed(
            &Machine,
            operationId,
            now,
            false
        );

        FinishSession(
            session,
            nil,
            TerminalError(Machine.state),
            -1
        );

        return;
    }

    BOOL validSignature =
        nativeError == nil &&
        signature != nil &&
        signature.length >= 8 &&
        signature.length <= 72 &&
        biometric_ecdsa_der_is_valid(
            signature.bytes,
            signature.length
        );

    /*
     * Authorization is recorded only after the
     * protected signing operation has succeeded.
     *
     * canEvaluatePolicy is never treated as proof
     * of biometric authorization.
     */

    if (validSignature && !ApplicationIsActive() &&
        now < Machine.deadline) {

        PendingSession = session;
        PendingSignature = signature;

        return;
    }

    if (validSignature) {

        bio_authorized(
            &Machine,
            operationId,
            now
        );
    }

    bio_worker_completed(
        &Machine,
        operationId,
        now,
        validSignature
    );

    if (Machine.state == BIO_SUCCEEDED) {

        FinishSession(
            session,
            signature,
            nil,
            0
        );

        return;
    }

    NSString *error = TerminalError(Machine.state);

    NSInteger code = -1;

    if (Machine.state == BIO_FAILED &&
        nativeError != nil) {

        code = nativeError.code;

        if ([nativeError.domain
                isEqualToString:LAErrorDomain]) {

            switch (nativeError.code) {

                case LAErrorUserCancel:
                case LAErrorAppCancel:
                    error = @"BIOMETRIC_CANCELLED";
                    break;

                case LAErrorSystemCancel:
                    error = @"BIOMETRIC_INTERRUPTED";
                    break;

                case LAErrorBiometryLockout:
                    error = @"BIOMETRIC_LOCKOUT";
                    break;

                default:
                    break;
            }

        } else if ([nativeError.domain
            isEqualToString:
                @"biometric_auth_plugin.crypto_probe"]) {

            error = nativeError.localizedDescription;
        }
    }

    FinishSession(
        session,
        nil,
        error,
        code
    );
}

@implementation SecureBiometricController

+ (BOOL)isBusy {

    RequireMainThread();

    InitializeController();

    return ControllerBusy() ||
        native_operation_busy();
}

+ (BOOL)cancelOperation:(uint64_t)operationId {

    RequireMainThread();

    InitializeController();

    SecureBiometricSession *session = ActiveSession;

    if (session == nil ||
        operationId == 0 ||
        session.operationId != operationId) {

        return NO;
    }

    if (!bio_cancel(
            &Machine,
            operationId,
            MonotonicMilliseconds()
        )) {

        return NO;
    }

    FinishSession(
        session,
        nil,
        TerminalError(Machine.state),
        -1
    );

    return YES;
}

+ (uint64_t)authenticateAndSign:
    (NSData *)challenge
    keyId:(NSString *)keyId
    reason:(NSString *)reason
    completion:(SecureBiometricCompletion)completion {

    RequireMainThread();

    InitializeController();

    if (completion == nil) {

        [NSException raise:NSInvalidArgumentException
            format:@"COMPLETION_REQUIRED"];
    }

    if (challenge == nil ||
        challenge.length < 32 ||
        challenge.length > 512) {

        return Reject(
            completion,
            @"INVALID_CHALLENGE"
        );
    }

    if (![SecureKeyProbe isValidKeyId:keyId]) {

        return Reject(
            completion,
            @"INVALID_KEY_ID"
        );
    }

    if (reason == nil ||
        reason.length == 0 ||
        reason.length > 256) {

        return Reject(
            completion,
            @"INVALID_AUTHENTICATION_REASON"
        );
    }

    if (CleanupFault) {

        return Reject(
            completion,
            @"NATIVE_CLEANUP_FAILED"
        );
    }

    if (ControllerBusy()) {

        return Reject(
            completion,
            @"BIOMETRIC_BUSY"
        );
    }

#if TARGET_OS_SIMULATOR

    return Reject(
        completion,
        @"SECURE_ENCLAVE_HARDWARE_REQUIRED"
    );

#endif

    if (!ApplicationIsActive()) {

        return Reject(
            completion,
            @"APPLICATION_INACTIVE"
        );
    }

    SecureBiometricSession *session =
        [[SecureBiometricSession alloc] init];

    NSMutableData *ownedChallenge = nil;

    NSString *ownedKeyId = [keyId copy];

    NSString *ownedReason = [reason copy];

    @try {

        ownedChallenge = [challenge mutableCopy];

        session.context = [[LAContext alloc] init];

        session.context.localizedReason = ownedReason;

        session.context.localizedFallbackTitle = @"";

        session.context
            .touchIDAuthenticationAllowableReuseDuration = 0;

        session.completion = completion;

    } @catch (NSException *exception) {

        (void)exception;

        [ownedChallenge resetBytesInRange:
            NSMakeRange(0, ownedChallenge.length)];

        [session.context invalidate];

        return Reject(
            completion,
            @"BIOMETRIC_START_FAILED"
        );
    }

    if (!native_operation_try_acquire(
            NATIVE_OWNER_SIGNING
        )) {

        [ownedChallenge resetBytesInRange:
            NSMakeRange(0, ownedChallenge.length)];

        [session.context invalidate];

        return Reject(
            completion,
            @"BIOMETRIC_BUSY"
        );
    }

    OwnsSigningReservation = YES;

    uint64_t operationId = bio_begin(
        &Machine,
        MonotonicMilliseconds(),
        OperationTimeoutMs
    );

    if (operationId == 0) {

        ReleaseSigningIfDrained();


        [ownedChallenge resetBytesInRange:
            NSMakeRange(0, ownedChallenge.length)];

        [session.context invalidate];

        return Reject(
            completion,
            @"BIOMETRIC_START_FAILED"
        );
    }

    session.operationId = operationId;

    ActiveSession = session;

    dispatch_source_t timer = dispatch_source_create(
        DISPATCH_SOURCE_TYPE_TIMER,
        0,
        0,
        dispatch_get_main_queue()
    );

    if (timer == nil) {

        [ownedChallenge resetBytesInRange:
            NSMakeRange(0, ownedChallenge.length)];

        bio_fail(
            &Machine,
            operationId,
            MonotonicMilliseconds()
        );

        dispatch_async(dispatch_get_main_queue(), ^{

            FinishSession(
                session,
                nil,
                TerminalError(Machine.state),
                -1
            );
        });

        return operationId;
    }

    session.timer = timer;

    __weak SecureBiometricSession *weakSession = session;

    uint64_t now = MonotonicMilliseconds();

    uint64_t remaining =
        Machine.deadline > now
            ? Machine.deadline - now
            : 0;

    dispatch_source_set_timer(
        timer,
        dispatch_time(
            DISPATCH_TIME_NOW,
            (int64_t)(remaining * NSEC_PER_MSEC)
        ),
        NSEC_PER_MSEC * 100,
        NSEC_PER_MSEC * 10
    );

    dispatch_source_set_event_handler(timer, ^{

        SecureBiometricSession *owner = weakSession;

        if (owner == nil ||
            ActiveSession != owner) {

            return;
        }

        if (bio_timeout(
                &Machine,
                owner.operationId,
                MonotonicMilliseconds()
            )) {

            FinishSession(
                owner,
                nil,
                @"BIOMETRIC_TIMEOUT",
                -1
            );
        }
    });

    dispatch_resume(timer);

    if (!bio_worker_start(
            &Machine,
            operationId,
            MonotonicMilliseconds()
        )) {

        [ownedChallenge resetBytesInRange:
            NSMakeRange(0, ownedChallenge.length)];

        if (Machine.active_id == operationId) {

            bio_fail(
                &Machine,
                operationId,
                MonotonicMilliseconds()
            );
        }

        dispatch_async(dispatch_get_main_queue(), ^{

            FinishSession(
                session,
                nil,
                TerminalError(Machine.state),
                -1
            );
        });

        return operationId;
    }

    atomic_store(
        &AuthorizedDeadline,
        Machine.deadline
    );

    atomic_store(
        &AuthorizedOperationId,
        operationId
    );

    dispatch_async(WorkerQueue, ^{

        @autoreleasepool {

            NSData *signature = nil;

            NSError *error = nil;

            @try {


                SigningOperationId = operationId;

                if (SigningAuthorization ||
                    !NativeSigningOperationIsCurrent()) {

                    error = [
                        NSError
                        errorWithDomain:
                            @"biometric_auth_plugin.controller"
                        code:27
                        userInfo:@{
                            NSLocalizedDescriptionKey:
                                @"SIGNING_NOT_AUTHORIZED"
                        }
                    ];

                } else {

                    SigningAuthorization = true;

                    @try {

                        signature = NativeSignProtectedChallenge(
                        ownedChallenge,
                        ownedKeyId,
                        ownedReason,
                        session.context,
                        &error
                    );

                    } @finally {

                        SigningAuthorization = false;
                        SigningOperationId = 0;
                    }
                }


            } @catch (NSException *exception) {

                (void)exception;

                signature = nil;

                error = [
                    NSError
                    errorWithDomain:
                        @"biometric_auth_plugin.controller"
                    code:-1
                    userInfo:nil
                ];

            } @finally {

                SigningAuthorization = false;
                SigningOperationId = 0;

                [ownedChallenge resetBytesInRange:
                    NSMakeRange(
                        0,
                        ownedChallenge.length
                    )
                ];
            }

            dispatch_async(dispatch_get_main_queue(), ^{

                WorkerCompleted(
                    session,
                    signature,
                    error
                );
            });
        }
    });

    return operationId;
}

@end
