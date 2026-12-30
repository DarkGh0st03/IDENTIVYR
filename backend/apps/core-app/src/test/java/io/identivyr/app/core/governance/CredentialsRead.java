package io.identivyr.app.core.governance;

import io.identivyr.governance.CredentialFacts.Credential;
import io.identivyr.governance.Declarations;
import java.util.List;

/** What the core tells the rule G10 about each account, before the rule leaves out what no policy names. */
public final class CredentialsRead {

    private CredentialsRead() {
    }

    public static List<Credential> of(GovernanceEvaluator evaluator, Declarations declared) {
        return evaluator.read(declared, true, (loaded, correlation) -> ObservedFacts.of(declared, loaded, correlation).credentials().credentials());
    }
}
