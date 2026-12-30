"""Deliberate faults in the trust-report command and the core's rule for Keycloak (apps/core-app), for mutate_module.py.

  JAVA_HOME=JDK25 python3 tools/mutation/mutate_module.py apps/core-app tools/mutation/trust_report.py

The sources are never modified on disk. Every fault must be KILLED.
"""

FAST = ["io.identivyr.app.core.access.TrustReportTest", "io.identivyr.app.core.observation.ConnectorAuthorizationTest"]
SLOW = []

T, C = "TrustReport.java", "ConnectorTypeRules.java"
K = "killed"

FAULTS = [
    ("link: a directory never read counts as observed", T, " && s.latestPublished() != null", "", K),
    ("link: two domains are one proof", T, 'domains.size() == 1 ? "proven" : "contradictory"', '"proven"', K),
    ("link: no identifier found is a proof", T, 'domains.isEmpty() ? "not-proven" : ', "", K),
    ("link: computers are not looked for", T, 'List.of("ad.user", "ad.computer")', 'List.of("ad.user")', K),
    ("link: computers are not told apart", T, 'type.equals("ad.computer")', "false", K),
    ("link: the whole SID passes as the domain", T, "sid.substring(0, sid.lastIndexOf('-'))", "sid", K),
    ("link: the reasons are swapped", T, 'observed ? "no-identifier-found" : "no-directory-observed"', 'observed ? "no-directory-observed" : "no-identifier-found"', K),
    ("link: all identifiers count as found", T, "matched += at.isEmpty() ? 0 : 1;", "matched += 1;", K),
    ("missing: clients not read are not said", T, "            if (!clients) {\n                miss(", "            if (false) {\n                miss(", K),
    ("missing: trusts not read are not said", T, "            if (!trusts) {\n                miss(", "            if (false) {\n                miss(", K),
    ("missing: accounts not read are not said", T, "            if (!accounts) {\n                miss(", "            if (false) {\n                miss(", K),
    ("missing: no account read is no account", T, "                if (uncounted.isEmpty()) {\n                    row.put(\"linked", "                if (true) {\n                    row.put(\"linked", K),
    ("missing: no imported account read is none", T, "                if (f.uncounted.isEmpty()) {", "                if (true) {", K),
    ("missing: a directory is not proven for want of accounts, and that is not said", T, 'f.uncounted.orElse("no-account-with-an-identifier")', '"no-account-with-an-identifier"', K),
    ("missing: an entry read in part counts as whole", T, "coverage.get(type).latestResult() == EntryResult.COMPLETE_ELIGIBLE ? Optional.empty()", "true ? Optional.empty()", K),
    ("missing: accounts read in part are said to be not read", T, 'Optional.of("accounts-not-read-completely")', 'Optional.of("accounts-not-read")', K),
    ("effects: what reading accounts can change is not said", T, "            if (accounts) {\n                about.put(", "            if (false) {\n                about.put(", K),
    ("effects: said where no account was read", T, "            if (accounts) {\n                about.put(", "            if (true) {\n                about.put(", K),
    ("missing: what the policy allows counts as read", T, "return coverage.containsKey(type) && coverage.get(type).latestResult() != EntryResult.NEVER_ATTEMPTED;", "return coverage.containsKey(type);", K),
    ("effects: the text leaves them out", T, 'if (s.containsKey("effects")) {', "if (false) {", K),
    ("row: a client without an account of its own is a trust", T, """if ("true".equals(o.applicableVersion().facts().get("service_account"))) {""", "if (true) {", K),
    ("missing: a realm never read is not said", T, 'miss(source, "source-never-read", "the realm was never read");', "", K),
    ("missing: no realm at all is not said", T, 'miss(null, "no-realm-read", "no Keycloak realm was read");', "", K),
    ("missing: an incomplete entry is not said", T, "if (c.latestResult() != EntryResult.COMPLETE_ELIGIBLE) {", "if (false) {", K),
    ("missing: an old entry is not said", T, "if (c.freshness() != null && c.freshness().state() != FreshnessState.FRESH) {", "if (false) {", K),
    ("missing: a type not allowed is not said", T, 'miss(source, "entry-not-covered", type + " is not in what this source is allowed to report");', "", K),
    ("missing: a run in progress is not said", T, "if (state.openRun() != null) {", "if (false) {", K),
    ("missing: undetermined service accounts are not said", T, "if (undetermined[0] > 0) {", "if (false) {", K),
    ("missing: a provider not read is not said", T, '"false".equals(ends.get(r.to().nativeId()).applicableVersion().facts().get("configuration_read"))', "false", K),
    ("row: an uncertain link is observed", T, "applicability == Applicability.CONTEMPORARY && end != null", "end != null", K),
    ("options: a source that is no realm is accepted", T, "if (options.source().isPresent() && realms.isEmpty()) {", "if (false) {", K),
    ("options: a misspelt option is passed on", T, ' || letters.startsWith("identivyr.trust") || letters.contains("trustreport")', "", K),
    ("rule: the identity of a realm is not required", C, "KEYCLOAK = new Rules(true,", "KEYCLOAK = new Rules(false,", K),
    ("rule: one instant may be claimed", C, 'new ObjectType("keycloak." + o), ConsistencyClass.BRACKETED', 'new ObjectType("keycloak." + o), ConsistencyClass.POINT_IN_TIME', K),
    ("rule: one instant may be claimed for a link", C, 'new RelationshipType("keycloak." + r), ConsistencyClass.BRACKETED', 'new RelationshipType("keycloak." + r), ConsistencyClass.POINT_IN_TIME', K),
    ("rule: the type is unknown to the core", C, '"keycloak", KEYCLOAK, ', "", K),
]
