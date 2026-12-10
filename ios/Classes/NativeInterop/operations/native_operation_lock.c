#include "native_operation_lock.h"
#include <stdatomic.h>

static atomic_int owner_state =
    ATOMIC_VAR_INIT(NATIVE_OWNER_NONE);

static bool valid_owner(NativeOperationOwner owner) {
    return owner == NATIVE_OWNER_KEYS ||
           owner == NATIVE_OWNER_SIGNING;
}

bool native_operation_try_acquire(
    NativeOperationOwner owner
) {
    if (!valid_owner(owner)) {
        return false;
    }

    int expected = NATIVE_OWNER_NONE;

    return atomic_compare_exchange_strong(
        &owner_state,
        &expected,
        owner
    );
}

bool native_operation_release(
    NativeOperationOwner owner
) {
    if (!valid_owner(owner)) {
        return false;
    }

    int expected = owner;

    return atomic_compare_exchange_strong(
        &owner_state,
        &expected,
        NATIVE_OWNER_NONE
    );
}

bool native_operation_busy(void) {
    return atomic_load(&owner_state) !=
        NATIVE_OWNER_NONE;
}


bool native_operation_is_owned_by(
    NativeOperationOwner owner
) {
    return valid_owner(owner) &&
        atomic_load(&owner_state) == (int)owner;
}
