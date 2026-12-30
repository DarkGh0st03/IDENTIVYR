"""Deliberate faults in the Active Directory connector's credential-date collection (read-plane-app), for mutate_module.py.

  IDV_LAB_PREBUILT_IMAGES=1 JAVA_HOME=JDK25 python3 tools/mutation/mutate_module.py apps/read-plane-app tools/mutation/credentials_report_connector.py

Each fault is a single, reverted change; the sources are never modified on disk. Every fault must be KILLED by a test.
The connector only ever reads dates as metadata, never a credential value; a fault that would read one is forbidden by
construction (ConnectorConfiguration/SecretValuePolicy reject such attribute and setting names), so it is not among these.
"""

A = "ActiveDirectoryConnector.java"

FAST = [
    "io.identivyr.app.readplane.connector.activedirectory.ActiveDirectoryCredentialDatesTest",
]
SLOW = []

FAULTS = [
    ("ad-connector: the date setting is on by default", A,
     'this.collectCredentialDates = boolSetting(configuration, "collect-account-dates");',
     "this.collectCredentialDates = true;", "killed"),
    ("ad-connector: lastLogonTimestamp is asked for on the main scan", A,
     "            entry.addAll(DATE_ATTRIBUTES);",
     "            entry.addAll(DATE_ATTRIBUTES);\n            entry.add(LAST_LOGON);", "killed"),
    ("ad-connector: the computer search runs even when the setting is off", A,
     "collectCredentialDates ? lastSignIn(d, unread, plan) : Map.of();",
     "lastSignIn(d, unread, plan);", "killed"),
    ("ad-connector: a readable but absent date no longer passes mayRead", A,
     '!e.values("pwdLastSet").isEmpty() || unread.mayRead(e, "pwdLastSet")',
     '!e.values("pwdLastSet").isEmpty()', "killed"),
    ("ad-connector: a readable but absent stored date is dropped instead of not-set", A,
     ': e.values("pwdLastSet").isEmpty() ? "not-set" // readable and absent: no recorded password-change time',
     ': e.values("pwdLastSet").isEmpty() ? "not-observed" // readable and absent: no recorded password-change time', "killed"),
    ("ad-connector: pwdLastSet present but not a number becomes not-set", A,
     ': "not-observed"); // present but not a number: read, not interpretable',
     ': "not-set"); // present but not a number: read, not interpretable', "killed"),
    ("ad-connector: pwdLastSet zero is not change-at-next-sign-in", A,
     '(v.get() == 0 ? "change-at-next-sign-in" : AdValues.fileTimeIso(v.get()).orElse("not-observed"))',
     '(v.get() == 0 ? "no-expiry" : AdValues.fileTimeIso(v.get()).orElse("not-observed"))', "killed"),
    ("ad-connector: an absent computed expiry becomes not-set instead of not-observed", A,
     'f.put("sign_in_key_expires_at", v.isEmpty() ? "not-observed"',
     'f.put("sign_in_key_expires_at", v.isEmpty() ? "not-set"', "killed"),
    ("ad-connector: the computed never-expiry sentinel is read as a date", A,
     ': v.get() == AdValues.FILETIME_NEVER ? "no-expiry" : v.get() == 0 ? "change-at-next-sign-in"',
     ': v.get() == AdValues.FILETIME_NEVER ? "not-observed" : v.get() == 0 ? "change-at-next-sign-in"', "killed"),
    ("ad-connector: accountExpires zero or sentinel is read as a date", A,
     '(v.get() == 0 || v.get() == AdValues.FILETIME_NEVER ? "no-expiry" : AdValues.fileTimeIso(v.get()).orElse("not-observed"))',
     '(false ? "no-expiry" : AdValues.fileTimeIso(v.get()).orElse("not-observed"))', "killed"),
    ("ad-connector: last sign-in present but not a number becomes never", A,
     ': e.values(LAST_LOGON).isEmpty() ? "never" // readable and absent: the computer never signed in\n                            : "not-observed"; // present but not a number',
     ': "never"; // present but not a number', "killed"),
    ("ad-connector: the separate search drops the attributes mayRead needs", A,
     'd.search(base, "(objectClass=computer)", List.of("objectGUID", "objectClass", "objectSid", DESCRIPTOR, LAST_LOGON), pageSize, e -> {',
     'd.search(base, "(objectClass=computer)", List.of("objectGUID", LAST_LOGON), pageSize, e -> {', "killed"),
    ("ad-connector: a failed separate search aborts the whole collection", A,
     'plan.problem(Problem.at(e.errorClass(), e.code(), new SourceLocator("ldap:last-sign-in:" + base)));',
     "throw e;", "killed"),
]
