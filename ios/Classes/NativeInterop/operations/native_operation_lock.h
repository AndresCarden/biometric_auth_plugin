#ifndef NATIVE_OPERATION_LOCK_H
#define NATIVE_OPERATION_LOCK_H

#include <stdbool.h>

typedef enum {
    NATIVE_OWNER_NONE = 0,
    NATIVE_OWNER_KEYS = 1,
    NATIVE_OWNER_SIGNING = 2
} NativeOperationOwner;

bool native_operation_try_acquire(NativeOperationOwner owner);
bool native_operation_release(NativeOperationOwner owner);
bool native_operation_busy(void);

__attribute__((visibility("hidden")))
bool native_operation_is_owned_by(
    NativeOperationOwner owner
);

#endif
