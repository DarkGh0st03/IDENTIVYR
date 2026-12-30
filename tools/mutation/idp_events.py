"""Deliberate faults in the collection of the identity provider's events (ADR-062), for mutate_module.py.

  IDV_LAB_PREBUILT_IMAGES=1 JAVA_HOME=JDK25 python3 tools/mutation/mutate_module.py apps/core-app tools/mutation/idp_events.py
"""

I = "io.identivyr.app.core.idp."
FAST = [I + "IdpEventTest", I + "IdpEventReaderTest"]
SLOW = [I + "IdpEventCollectionIT", I + "IdpEventsCollectIT"]
EVENT, READER, COLLECT, COMMAND = ("IdpEvent.java", "IdpEventReader.java", "IdpEventCollection.java", "IdpEventsCollect.java")

FAULTS = [
    ("the name of any role is kept", EVENT, 'names.add(name != null && ROLES.contains(name) ? name : "other");', 'names.add(name == null ? "other" : name);', "killed"),
    ("a role without details is no role", EVENT, 'return List.of("not-observed");', "return List.of();", "killed"),
    ("the kind of any credential is kept", EVENT, 'CREDENTIALS.contains(type) ? type : "other"', "type", "killed"),
    ("an administrator of another realm is one of ours", EVENT, 'realm.equals(text(event, "realmId")) ? "same" : "other"', '"same"', "killed"),
    ("whose account it is gets lost", EVENT, "target != null ? new Target(\"idp_user\", target)", "false ? new Target(\"idp_user\", target)", "killed"),
    ("a refused change is a change", EVENT, 'text(event, "error") == null ? Outcome.SUCCESS : Outcome.FAILURE', "Outcome.SUCCESS", "killed"),
    ("the time is that of the reading", EVENT, "Instant at = Instant.ofEpochMilli(time.asLong());", "Instant at = Instant.now();", "killed"),
    ("an account that was disabled is not told", EVENT, 'payload.put("enabled", Boolean.parseBoolean(after));', "", "killed"),
    ("recording turned off is not told", EVENT, 'off(representation.path("adminEventsEnabled")) ||', "", "killed"),
    ("fewer kinds recorded are not told", EVENT, "|| !enabled.isEmpty() && !enabled.containsAll(USER_TYPES)", "", "killed"),
    ("a change of the realm without details is fine", EVENT, 'return !operation.equals("ACTION");', "return false;", "killed"),
    ("an action on the realm is a change of the recording", EVENT, 'return !operation.equals("ACTION");', "return true;", "killed"),
    ("details turned off are not told", EVENT, 'off(representation.path("adminEventsDetailsEnabled")) ||', "", "killed"),
    ("details that are not recorded are no gap", COLLECT, "if (!recording.adminEventDetails()) {", "if (false) {", "killed"),
    ("a realm that does not say it records details does", READER, ' || !c.path("adminEventsDetailsEnabled").isBoolean()', "", "killed"),
    ("the group that somebody joins is lost", EVENT, 'payload.put("group", joined);', "", "killed"),
    ("the group that gets a role is lost", EVENT, 'members != null ? new Target("idp_group", members)', 'false ? new Target("idp_group", members)', "killed"),
    ("a default group is no group", EVENT, "(?:default-)?groups/(", "groups/(", "killed"),
    ("a role inside another is not told", EVENT, 'resource.endsWith("ROLE_MAPPING") || into != null', 'resource.endsWith("ROLE_MAPPING")', "killed"),
    ("the other role is not told", EVENT, 'payload.put("into", into(into));', "", "killed"),
    ("the name of any other role is kept", EVENT, '? "default-roles" : "other";', '? "default-roles" : role;', "killed"),
    ("the two kinds share their identifiers", EVENT, '("idp-event:" + kind + ":" + id)', '("idp-event:" + id)', "killed"),
    ("a page skips the events of its last instant", READER, "            since = last;\n", "            since = last + 1;\n", "killed"),
    ("only one page is read", READER, "if (answer.size() < asked) {", "if (true) {", "killed"),
    ("events out of order are taken", READER, "if (time < last || ", "if (", "killed"),
    ("a page that is too large ends the reading as if done", READER, 'throw new ReadException("idp-event-too-large");', "return;", "killed"),
    ("an answer that is no list is empty", READER, '''            if (!answer.isArray()) {
                throw new ReadException("idp-answer-not-valid");''', '''            if (!answer.isArray()) {
                return;''', "killed"),
    ("a refusal is an answer", READER, "if (answer.statusCode() >= 400 && answer.statusCode() < 500) {", "if (false) {", "killed"),
    ("administration events that are not recorded are no gap", COLLECT, "if (!recording.adminEvents()) {", "if (false) {", "killed"),
    ("a kind that is not recorded is no gap", COLLECT, " || !recording.userTypes().containsAll(IdpEvent.USER_TYPES)", "", "killed"),
    ("deleted events are no gap", COLLECT, "                gaps.add(missing); //", "                //", "killed"),
    ("an event that expired was deleted", COLLECT, "(kept || before.at().plus(lifetime).isAfter(started.plus(OVERLAP)))", "true", "killed"),
    ("a late collection is no gap", COLLECT, "                gaps.add(expired);", "", "killed"),
    ("an event that is not readable is skipped in silence", COLLECT, "                    gaps.add(Gap.EVENT_NOT_READABLE);", "", "killed"),
    ("recording that was stopped meanwhile is no gap", COLLECT, "                        gaps.add(Gap.RECORDING_CHANGED);", "", "killed"),
    ("nothing is read again", COLLECT, "before.at().minus(OVERLAP)", "before.at()", "killed"),
    ("two collections at once", COLLECT, "if (!locked(connection)) {", "if (false) {", "killed"),
    ("a gap ends well in the ledger", COLLECT, "gaps.isEmpty() ? Outcome.SUCCESS : Outcome.FAILURE", "Outcome.SUCCESS", "killed"),
    ("a gap ends with 0", COMMAND, "                return 3;", "                return 0;", "killed"),
    ("a failure leaves no trace", COMMAND, "            collection.failed(reason);", "", "killed"),
    ("no secret is a failure and not a setting", COMMAND, 'return ended(event, "client-secret-not-configured", 2);', 'return ended(event, "client-secret-not-configured", 1);', "killed"),
]
