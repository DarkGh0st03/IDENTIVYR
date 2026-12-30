package io.identivyr.app.core.remediation;

import io.identivyr.approval.RoleBindingDeletion;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

/** The authority as the core sees it: operations are kept under their identifier, and a repeated request changes nothing. */
final class StandInAuthority implements AuthorityClient {

    static final class Operation {
        String document;
        String digest;
        String state = "AWAITING_REQUESTER";
        final List<Attempt> attempts = new ArrayList<>();

        /** The first call opens an attempt, the next ones report about it. */
        void attempt(String outcome, Instant reportedAt) {
            state = "EXECUTING";
            attempts.clear();
            attempts.add(new Attempt(1, outcome, reportedAt));
        }

        void conclude(String outcome, Instant reportedAt) {
            attempt(outcome, reportedAt);
            state = "CONCLUDED";
        }
    }

    final Map<UUID, Operation> operations = new ConcurrentHashMap<>();
    volatile Checkpoint lastCheckpoint = new Checkpoint(0, "");
    volatile boolean away;
    volatile boolean statusAway;
    volatile boolean loseAnswers;
    volatile boolean refuseCheckpoints;
    /** How many positions it took, and how many it refused because they were not after the last. */
    volatile int checkpoints;
    volatile int rewound;
    volatile String refuse;
    /** Asked about this operation it fails in a way that nobody foresaw. */
    volatile UUID broken;

    private void answer() throws UnavailableException {
        if (away) {
            throw new UnavailableException("away");
        }
    }

    @Override
    public synchronized void submit(UUID id, String document, String impact, Checkpoint checkpoint) throws RefusedException, UnavailableException {
        answer();
        if (refuse != null) {
            throw new RefusedException(refuse);
        }
        checkpoint(checkpoint);
        operations.computeIfAbsent(id, k -> {
            Operation operation = new Operation();
            operation.document = document;
            operation.digest = RoleBindingDeletion.parse(document.getBytes(StandardCharsets.UTF_8)).digest();
            return operation;
        });
        if (loseAnswers) {
            throw new UnavailableException("lost");
        }
    }

    @Override
    public Optional<Status> status(UUID id) throws UnavailableException {
        answer();
        if (id.equals(broken)) {
            throw new IllegalStateException("not foreseen");
        }
        if (statusAway) {
            throw new UnavailableException("status away");
        }
        return Optional.ofNullable(operations.get(id)).map(o -> new Status(o.digest, o.state, List.copyOf(o.attempts)));
    }

    @Override
    public synchronized void checkpoint(Checkpoint checkpoint) throws RefusedException, UnavailableException {
        answer();
        if (refuseCheckpoints) {
            throw new RefusedException("checkpoint_rewound");
        }
        if (checkpoint.equals(lastCheckpoint)) {
            return;
        }
        if (checkpoint.sequence() <= lastCheckpoint.sequence()) { // As OperationService.recordCheckpoint.
            rewound++;
            throw new RefusedException("checkpoint_rewound");
        }
        lastCheckpoint = checkpoint;
        checkpoints++;
    }
}
