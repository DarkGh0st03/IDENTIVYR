"""Deliberate faults in the credentials rule (G10). See mutate_module.py; FAST are the governance tests that must catch them.

  python3 -I tools/mutation/mutate_module.py modules/governance tools/mutation/credential_rule.py
"""
CR = 'CredentialRules.java'
PD = 'CredentialPolicyDecoder.java'
DE = 'Declarations.java'
K = 'killed'

FAST = ['io.identivyr.governance.CredentialRulesTest', 'io.identivyr.governance.DeclarationsTest']
SLOW = []

FAULTS = [
    # --- severities (no high; ADR-051) ---
    ('account expiry low not medium', CR, 'c.accountExpiry(), p, Axis.ACCOUNT_EXPIRY, Severity.MEDIUM, false)', 'c.accountExpiry(), p, Axis.ACCOUNT_EXPIRY, Severity.LOW, false)', K),
    ('account expiry high not medium', CR, 'c.accountExpiry(), p, Axis.ACCOUNT_EXPIRY, Severity.MEDIUM, false)', 'c.accountExpiry(), p, Axis.ACCOUNT_EXPIRY, Severity.HIGH, false)', K),
    ('password expiry medium not low', CR, 'Axis.PASSWORD_EXPIRY, Severity.LOW, p.expiryRequired())', 'Axis.PASSWORD_EXPIRY, Severity.MEDIUM, p.expiryRequired())', K),
    ('mandatory expiry not required', CR, 'Axis.PASSWORD_EXPIRY, Severity.LOW, p.expiryRequired())', 'Axis.PASSWORD_EXPIRY, Severity.LOW, false)', K),
    ('expiring medium not low', CR, 'violation(s, c, axis, State.EXPIRING, Severity.LOW, p);', 'violation(s, c, axis, State.EXPIRING, Severity.MEDIUM, p);', K),
    ('older-than-max-age low not medium', CR, 'violation(s, c, Axis.PASSWORD_AGE, State.OLDER_THAN_MAX_AGE, Severity.MEDIUM, p);', 'violation(s, c, Axis.PASSWORD_AGE, State.OLDER_THAN_MAX_AGE, Severity.LOW, p);', K),
    ('mandatory-expiry-none low not medium', CR, 'violation(s, c, axis, State.EXPIRY_REQUIRED_BUT_NONE, Severity.MEDIUM, p);', 'violation(s, c, axis, State.EXPIRY_REQUIRED_BUT_NONE, Severity.LOW, p);', K),
    # --- the state reported ---
    ('expired reported as expiring', CR, 'violation(s, c, axis, State.EXPIRED, expiredSeverity, p);', 'violation(s, c, axis, State.EXPIRING, expiredSeverity, p);', K),
    ('expiring reported as expired', CR, 'violation(s, c, axis, State.EXPIRING, Severity.LOW, p);', 'violation(s, c, axis, State.EXPIRED, Severity.LOW, p);', K),
    ('mandatory-none reported as expired', CR, 'violation(s, c, axis, State.EXPIRY_REQUIRED_BUT_NONE, Severity.MEDIUM, p);', 'violation(s, c, axis, State.EXPIRED, Severity.MEDIUM, p);', K),
    # --- expiry logic ---
    ('expired never a violation', CR, '                    violation(s, c, axis, State.EXPIRED, expiredSeverity, p);', '                    s.compliant("not-expired", evidence(c, axis, "not-expired", p));', K),
    ('no-expiry violates even when not required', CR, 'if (expiryRequired) {', 'if (true) {', K),
    ('no-expiry never violates', CR, 'if (expiryRequired) {', 'if (false) {', K),
    ('expiring window inverted', CR, '                        && !at.minus(Duration.ofDays(p.warnBeforeDays().get())).isAfter(now)) {', '                        && at.minus(Duration.ofDays(p.warnBeforeDays().get())).isAfter(now)) {', K),
    ('expiring ignores the warn window', CR, 'if (p.warnBeforeDays().isPresent()', 'if (false && p.warnBeforeDays().isPresent()', K),
    ('expiring whenever a window is set', CR, '                if (p.warnBeforeDays().isPresent()\n                        && !at.minus(Duration.ofDays(p.warnBeforeDays().get())).isAfter(now)) {', '                if (p.warnBeforeDays().isPresent()) {', K),
    # --- the time test (review correction 4) ---
    ('expired before the reading is still judged', CR, 'if (e.at().isPresent() && e.at().get().isAfter(c.observed().since())) {', 'if (false) {', K),
    ('expired compared the wrong way', CR, 'if (e.at().isPresent() && e.at().get().isAfter(c.observed().since())) {', 'if (e.at().isPresent() && e.at().get().isBefore(c.observed().since())) {', K),
    ('age too-old compared to now not reading', CR, '} else if (tooOld.isAfter(c.observed().since())) {', '} else if (false) {', K),
    ('within-max-age the wrong way', CR, 'if (tooOld.isAfter(now)) {', 'if (tooOld.isBefore(now)) {', K),
    ('max-age added the wrong sign', CR, 'Instant tooOld = c.changedAt().at().get().plus(Duration.ofDays(maxAge));', 'Instant tooOld = c.changedAt().at().get().minus(Duration.ofDays(maxAge));', K),
    # --- closure (review correction 3): disabled / can-login closes ---
    ('disabled does not close the expiry axes', CR, '    private void expiry(Case s, Credential c, Expiry e, CredentialPolicy p, Axis axis, Severity expiredSeverity,\n            boolean expiryRequired) {\n        if (disabled(c)) {', '    private void expiry(Case s, Credential c, Expiry e, CredentialPolicy p, Axis axis, Severity expiredSeverity,\n            boolean expiryRequired) {\n        if (false) {', K),
    ('disabled read the wrong way', CR, 'return c.enabled().isPresent() && !c.enabled().get();', 'return c.enabled().isPresent() && c.enabled().get();', K),
    ('enabled-not-observed is judged anyway (expiry)', CR, '        if (c.enabled().isEmpty()) {\n            s.notEvaluable(enabledNotObserved(c));\n            return;\n        }\n        Instant now = rules.facts.evaluatedAt();', '        if (c.enabled().isEmpty()) {\n            s.notEvaluable(enabledNotObserved(c));\n        }\n        Instant now = rules.facts.evaluatedAt();', K),
    # --- state x type ---
    ('managed account is judged for age', CR, 'if (c.managed()) {', 'if (false) {', K),
    ('k8s password-expiry is applicable not evaluable', CR, '            // The Secret\'s rotation is not observed, but the policy asks for it: not evaluable, counted by G05.\n            s.notEvaluable("k8s-secret-not-observed");', '            // The Secret\'s rotation is not observed, but the policy asks for it: not evaluable, counted by G05.\n            s.notApplicable("k8s-secret-not-observed");', K),
    ('k8s account-expiry evaluable not applicable', CR, '            // A referenced Secret has no account expiry: this axis can never open a finding, so it is not for G05.\n            s.notApplicable("no-account-expiry");', '            // A referenced Secret has no account expiry: this axis can never open a finding, so it is not for G05.\n            s.notEvaluable("no-account-expiry");', K),
    ('pg role gets an account expiry', CR, '        if (isDatabaseRole(c)) {\n            // A PostgreSQL role\'s only expiry is its password (VALID UNTIL); there is no separate account expiry.\n            s.notApplicable("no-account-expiry");\n            return;\n        }\n', '', K),
    ('age judged with no max-age', CR, 'if (p.maxAgeDays().isEmpty()) {\n            // The policy does not ask about age for this pair: nothing to judge.\n            return;\n        }', 'if (false) {\n            // The policy does not ask about age for this pair: nothing to judge.\n            return;\n        }', K),
    # --- the policy pair is honoured ---
    ('judges a pair with no policy', CR, '            if (p == null) {\n                // G10 judges only the pairs a policy names (review correction 6).\n                continue;\n            }', '            if (p == null) {\n                p = new CredentialPolicy(java.util.Optional.empty(), true, java.util.Optional.empty());\n            }', K),
    # --- coverage grouping (review correction 8) ---
    ('a gap of a named source is dropped', CR, 'if (rules.declared.credentialPolicies().stream().noneMatch(k -> coversGap(k, u.object()))) {', 'if (true) {', K),
    ('coverage ignores the object type', CR, 'return object.type().equals("credential-coverage") || k.type().equals(object.type());', 'return true;', K),
    # --- no date in a finding (review correction 1): the change instant is reachable in violation() via the credential ---
    ('the change instant leaks into the evidence', CR, 'values.put("state", state);', 'values.put("state", state);\n        c.changedAt().at().ifPresent(at -> values.put("changedAt", at.toString()));', K),
    # --- CredentialPolicyDecoder: strict reading (review correction 6) ---
    ('unknown source accepted', PD, 'if (types.isEmpty()) {', 'if (false) {', K),
    ('type not of source accepted', PD, 'if (!types.contains(type)) {', 'if (false) {', K),
    ('empty policy accepted', PD, 'if (maxAge.isEmpty() && !expiryRequired && warn.isEmpty()) {', 'if (false) {', K),
    ('field not for type accepted', PD, 'if (type.equals(Declarations.COMPUTER) && (maxAge.isPresent() || expiryRequired)) {', 'if (false) {', K),
    ('zero days accepted', PD, 'if (!(v instanceof Integer n) || n < 1 || n > MAX_DAYS) {', 'if (!(v instanceof Integer n) || n < 0 || n > MAX_DAYS) {', K),
    ('duplicate pair accepted', PD, 'once(out.put(new CredentialPolicyKey(source, type), new CredentialPolicy(maxAge, expiryRequired, warn)), at);', 'out.put(new CredentialPolicyKey(source, type), new CredentialPolicy(maxAge, expiryRequired, warn));', K),
    ('unknown key accepted', PD, 'if (!(e.getKey() instanceof String key) || !KEYS.contains(key)) {', 'if (!(e.getKey() instanceof String key)) {', K),
    ('directory loses the computer type', PD, 'return Set.of(Declarations.USER, Declarations.COMPUTER);', 'return Set.of(Declarations.USER);', K),
    ('reason no longer required', PD, '            text(o, "reason", at);', '', K),
    # --- the common present gate (review correction 1): only a current reading is judged ---
    ('present gate removed on account-expiry', CR,
     '            return; // only a current reading is judged (ADR-051 point 4); otherwise absent in a clean reading, else not evaluable',
     '            ; // only a current reading is judged (ADR-051 point 4); otherwise absent in a clean reading, else not evaluable', K),
    ('present gate removed on password-expiry', CR,
     'Case s = rules.new Case(Rule.G10, c.account(), PASSWORD_EXPIRY);\n        if (!rules.present(s, c.account(), c.observed())) {\n            return; // only a current reading is judged (ADR-051 point 4)',
     'Case s = rules.new Case(Rule.G10, c.account(), PASSWORD_EXPIRY);\n        if (!rules.present(s, c.account(), c.observed())) {\n            ; // only a current reading is judged (ADR-051 point 4)', K),
    ('present gate removed on password-age', CR,
     'Case s = rules.new Case(Rule.G10, c.account(), PASSWORD_AGE);\n        if (!rules.present(s, c.account(), c.observed())) {\n            return; // only a current reading is judged (ADR-051 point 4)',
     'Case s = rules.new Case(Rule.G10, c.account(), PASSWORD_AGE);\n        if (!rules.present(s, c.account(), c.observed())) {\n            ; // only a current reading is judged (ADR-051 point 4)', K),
    # --- Declarations: G10 off without a policy ---
    ('G10 on with no policy', DE, '!credentialPolicy.isEmpty()', 'true', K),
]
