package io.identivyr.app.core.remediation;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

/** What the core may say to the Approval Authority and ask it (ADR-052 §4). Every request can be repeated. */
public interface AuthorityClient {

    /** The core's ledger at one moment. The authority keeps it, so that the core cannot rewrite what came before. */
    record Checkpoint(long sequence, String hash) {
    }

    record Attempt(int number, String outcome, Instant reportedAt) {
    }

    record Status(String digest, String state, List<Attempt> attempts) {
        public Status {
            attempts = List.copyOf(attempts);
        }
    }

    /** The authority read the request and said no. */
    final class RefusedException extends Exception {
        private final String code;

        RefusedException(String code) {
            super(code, null, false, false);
            this.code = code;
        }

        public String code() {
            return code;
        }
    }

    /** No usable answer: nothing is known, ask again later. */
    final class UnavailableException extends Exception {
        UnavailableException(String reason) {
            super(reason, null, false, false);
        }
    }

    void submit(UUID operation, String document, String impact, Checkpoint checkpoint) throws RefusedException, UnavailableException;

    /** Empty if the authority does not know the operation. */
    Optional<Status> status(UUID operation) throws UnavailableException;

    void checkpoint(Checkpoint checkpoint) throws RefusedException, UnavailableException;
}
