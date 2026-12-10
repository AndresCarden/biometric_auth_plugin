#include "operation_state.h"
#include <stddef.h>
#include <string.h>

void bio_init(BioMachine *machine) {
    if (machine != NULL) {
        memset(machine, 0, sizeof(*machine));
    }
}

bool bio_busy(const BioMachine *machine) {
    return machine != NULL &&
        (machine->active_id != 0 ||
         machine->worker_id != 0);
}

static bool current(
    const BioMachine *machine,
    uint64_t id
) {
    return machine != NULL &&
        id != 0 &&
        machine->active_id == id;
}

static bool valid_time(
    BioMachine *machine,
    uint64_t now
) {
    if (machine == NULL ||
        now < machine->last_now) {
        return false;
    }

    machine->last_now = now;

    return true;
}

static bool finish(
    BioMachine *machine,
    uint64_t id,
    BioState state
) {
    if (!current(machine, id)) {
        return false;
    }

    machine->state = state;
    machine->terminal_id = id;
    machine->terminal_count++;
    machine->active_id = 0;

    /*
     * worker_id deliberately remains reserved
     * until worker completion is confirmed.
     */

    return true;
}

uint64_t bio_begin(
    BioMachine *machine,
    uint64_t now,
    uint64_t timeout
) {
    if (machine == NULL ||
        bio_busy(machine) ||
        timeout == 0 ||
        timeout > UINT64_MAX - now ||
        machine->sequence == UINT64_MAX ||
        machine->terminal_count == UINT64_MAX ||
        !valid_time(machine, now)) {
        return 0;
    }

    machine->sequence++;
    machine->active_id = machine->sequence;
    machine->deadline = now + timeout;
    machine->state = BIO_AUTHENTICATING;

    return machine->active_id;
}

bool bio_worker_start(
    BioMachine *machine,
    uint64_t id,
    uint64_t now
) {
    if (!current(machine, id) ||
        !valid_time(machine, now)) {
        return false;
    }

    if (now >= machine->deadline) {
        finish(machine, id, BIO_TIMED_OUT);
        return false;
    }

    if (machine->state != BIO_AUTHENTICATING ||
        machine->worker_id != 0) {
        return false;
    }

    machine->worker_id = id;

    return true;
}

bool bio_authorized(
    BioMachine *machine,
    uint64_t id,
    uint64_t now
) {
    if (!current(machine, id) ||
        !valid_time(machine, now)) {
        return false;
    }

    if (now >= machine->deadline) {
        finish(machine, id, BIO_TIMED_OUT);
        return false;
    }

    if (machine->state != BIO_AUTHENTICATING ||
        machine->worker_id != id) {
        return false;
    }

    machine->state = BIO_SIGNING;

    return true;
}

static bool terminate(
    BioMachine *machine,
    uint64_t id,
    uint64_t now,
    BioState state
) {
    if (!current(machine, id) ||
        !valid_time(machine, now)) {
        return false;
    }

    if (now >= machine->deadline) {
        return finish(
            machine, id, BIO_TIMED_OUT
        );
    }

    return finish(machine, id, state);
}

bool bio_cancel(
    BioMachine *machine,
    uint64_t id,
    uint64_t now
) {
    return terminate(
        machine, id, now, BIO_CANCELLED
    );
}

bool bio_interrupt(
    BioMachine *machine,
    uint64_t id,
    uint64_t now
) {
    return terminate(
        machine, id, now, BIO_INTERRUPTED
    );
}

bool bio_fail(
    BioMachine *machine,
    uint64_t id,
    uint64_t now
) {
    return terminate(
        machine, id, now, BIO_FAILED
    );
}

bool bio_timeout(
    BioMachine *machine,
    uint64_t id,
    uint64_t now
) {
    if (!current(machine, id) ||
        !valid_time(machine, now) ||
        now < machine->deadline) {
        return false;
    }

    return finish(
        machine, id, BIO_TIMED_OUT
    );
}

bool bio_worker_completed(
    BioMachine *machine,
    uint64_t id,
    uint64_t now,
    bool signature_valid
) {
    if (machine == NULL ||
        id == 0 ||
        machine->worker_id != id) {
        return false;
    }

    /*
     * The owner worker has returned.
     * Release only its reservation.
     */

    machine->worker_id = 0;

    if (!current(machine, id)) {
        return false;
    }

    if (!valid_time(machine, now)) {
        return finish(
            machine, id, BIO_FAILED
        );
    }

    if (now >= machine->deadline) {
        return finish(
            machine, id, BIO_TIMED_OUT
        );
    }

    if (machine->state != BIO_SIGNING ||
        !signature_valid) {
        return finish(
            machine, id, BIO_FAILED
        );
    }

    return finish(
        machine, id, BIO_SUCCEEDED
    );
}
