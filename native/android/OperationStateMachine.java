package com.example.nativeinterop.biometric;

final class OperationStateMachine {

    enum State {
        AUTHENTICATING,
        SIGNING,
        SUCCEEDED,
        CANCELLED,
        TIMED_OUT,
        FAILED,
        INTERRUPTED
    }

    static final class Operation {

        final long id;
        final long deadline;

        State state = State.AUTHENTICATING;

        int terminalCount;

        Operation(long id, long deadline) {
            this.id = id;
            this.deadline = deadline;
        }

        boolean terminal() {
            return state != State.AUTHENTICATING
                && state != State.SIGNING;
        }
    }

    private final Thread owner =
        Thread.currentThread();

    private long sequence;

    private Operation active;

    private long workerOwner;

    private void requireOwner() {

        if (Thread.currentThread() != owner) {
            throw new IllegalStateException(
                "OWNER_THREAD_REQUIRED"
            );
        }
    }

    Operation begin(long now, long timeout) {

        requireOwner();

        if (now < 0 || timeout <= 0) {
            throw new IllegalArgumentException(
                "INVALID_DEADLINE"
            );
        }

        if (active != null || workerOwner != 0) {
            throw new IllegalStateException(
                "BIOMETRIC_BUSY"
            );
        }

        long deadline = Math.addExact(now, timeout);

        sequence = Math.incrementExact(sequence);

        active = new Operation(sequence, deadline);

        return active;
    }

    private boolean current(long id) {

        return active != null
            && active.id == id
            && !active.terminal();
    }

    boolean authorized(long id, long now) {

        requireOwner();

        if (!current(id)) {
            return false;
        }

        if (now >= active.deadline) {
            finish(id, State.TIMED_OUT);
            return false;
        }

        if (active.state != State.AUTHENTICATING
                || workerOwner != 0) {
            return false;
        }

        active.state = State.SIGNING;
        workerOwner = id;

        return true;
    }

    boolean cancel(long id) {

        requireOwner();

        return finish(id, State.CANCELLED);
    }

    boolean interrupt(long id) {

        requireOwner();

        return finish(id, State.INTERRUPTED);
    }

    boolean fail(long id) {

        requireOwner();

        return finish(id, State.FAILED);
    }

    boolean timeout(long id, long now) {

        requireOwner();

        if (!current(id)
                || now < active.deadline) {
            return false;
        }

        return finish(id, State.TIMED_OUT);
    }

    boolean workerCompleted(
            long id,
            long now,
            boolean validSignature) {

        requireOwner();

        if (workerOwner != id || id == 0) {
            return false;
        }

        workerOwner = 0;

        if (!current(id)) {
            return false;
        }

        if (active.state != State.SIGNING) {
            finish(id, State.FAILED);
            return false;
        }

        if (now >= active.deadline) {
            finish(id, State.TIMED_OUT);
            return false;
        }

        if (!validSignature) {
            finish(id, State.FAILED);
            return false;
        }

        return finish(id, State.SUCCEEDED);
    }

    private boolean finish(long id, State state) {

        if (!current(id)) {
            return false;
        }

        active.state = state;
        active.terminalCount++;

        active = null;

        return true;
    }

    boolean busy() {

        requireOwner();

        return active != null || workerOwner != 0;
    }
}
