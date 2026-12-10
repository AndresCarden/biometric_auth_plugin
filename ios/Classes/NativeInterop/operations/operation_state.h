#ifndef BIOMETRIC_OPERATION_STATE_H
#define BIOMETRIC_OPERATION_STATE_H

#include <stdbool.h>
#include <stdint.h>

typedef enum {
    BIO_IDLE = 0,
    BIO_AUTHENTICATING = 1,
    BIO_SIGNING = 2,
    BIO_SUCCEEDED = 3,
    BIO_CANCELLED = 4,
    BIO_TIMED_OUT = 5,
    BIO_FAILED = 6,
    BIO_INTERRUPTED = 7
} BioState;

typedef struct {
    uint64_t sequence;
    uint64_t active_id;
    uint64_t worker_id;
    uint64_t deadline;
    uint64_t last_now;
    uint64_t terminal_count;
    uint64_t terminal_id;
    BioState state;
} BioMachine;

/*
 * All calls must be serialized by the native controller.
 * This component performs no authentication or signing.
 * Time is supplied by a monotonic clock in milliseconds.
 */

void bio_init(BioMachine *machine);

bool bio_busy(const BioMachine *machine);

uint64_t bio_begin(
    BioMachine *machine,
    uint64_t now,
    uint64_t timeout
);

bool bio_worker_start(
    BioMachine *machine,
    uint64_t id,
    uint64_t now
);

bool bio_authorized(
    BioMachine *machine,
    uint64_t id,
    uint64_t now
);

bool bio_cancel(
    BioMachine *machine,
    uint64_t id,
    uint64_t now
);

bool bio_interrupt(
    BioMachine *machine,
    uint64_t id,
    uint64_t now
);

bool bio_timeout(
    BioMachine *machine,
    uint64_t id,
    uint64_t now
);

bool bio_fail(
    BioMachine *machine,
    uint64_t id,
    uint64_t now
);

bool bio_worker_completed(
    BioMachine *machine,
    uint64_t id,
    uint64_t now,
    bool signature_valid
);

#endif
