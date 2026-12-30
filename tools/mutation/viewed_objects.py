"""ADR-065: deliberate faults of the names of viewed objects in the ledger, and of the search for who looked, for mutate_module.py.

  JAVA_HOME=JDK25 python3 tools/mutation/mutate_module.py apps/core-app tools/mutation/viewed_objects.py --workers 3

Needs Docker. The last fault changes nothing and has to survive: if Docker stops, every fault looks detected, and that one too.
"""
ROOT = 'io.identivyr.app.core.'
FAST = [ROOT + 'audit.ViewedObjectsTest']
SLOW = [ROOT + 'projection.ViewedObjectsIT', ROOT + 'projection.IdentityHistoryIT']

KEYS, WRITER, STORE, SEARCH = 'ViewedObjects.java', 'AdminAuditRecorder.java', 'JdbcLedger.java', 'LedgerController.java'
IDENTITY, HISTORY, GRAPH, SETTINGS = 'IdentityController.java', 'IdentityHistoryController.java', 'NeighbourController.java', 'application.yml'


def best_effort(file, text):
    return file, 'audit.recordTellingFailure(' + text, 'audit.recordFailure(' + text


FAULTS = [(n, f, a, b, 'killed') for n, f, a, b in [
    # The name
    ('no key in the name', KEYS, 'mac.init(new SecretKeySpec(key, "HmacSHA256"));', 'mac.init(new SecretKeySpec(new byte[32], "HmacSHA256"));'),
    ('text can move between the parts', KEYS, '                mac.update(ByteBuffer.allocate(Integer.BYTES).putInt(bytes.remaining()).flip());\n', ''),
    ('the source is not in the name', KEYS, 'return target(keys.getFirst(), OBJECT, source, type, nativeId);', 'return target(keys.getFirst(), OBJECT, "", type, nativeId);'),
    ('the type is not in the name', KEYS, 'return target(keys.getFirst(), OBJECT, source, type, nativeId);', 'return target(keys.getFirst(), OBJECT, source, "", nativeId);'),
    ('an object named as an identity', KEYS, '("idv-viewed/1/" + what + "\\n")', '("idv-viewed/1/" + (what.equals("name") ? what : "x") + "\\n")'),
    ('broken text replaced', KEYS, 'StandardCharsets.UTF_8.newEncoder().encode(CharBuffer.wrap(part))', 'StandardCharsets.UTF_8.newEncoder().onMalformedInput(java.nio.charset.CodingErrorAction.REPLACE).encode(CharBuffer.wrap(part))'),
    ('the last key writes', KEYS, 'return target(keys.getFirst(), OBJECT, source, type, nativeId);', 'return target(keys.getLast(), OBJECT, source, type, nativeId);'),
    ('only the first key searches', KEYS, 'return keys.stream().map(k -> target(k, OBJECT', 'return keys.stream().limit(1).map(k -> target(k, OBJECT'),
    ('only the first key searches an identity', KEYS, 'keys.stream().map(k -> target(k, IDENTITY', 'keys.stream().limit(1).map(k -> target(k, IDENTITY'),
    ('an identity of before is not searched', KEYS, 'Stream.of(new Target("identity", id))', 'Stream.<Target>empty()'),
    # The file of the keys
    ('any text is a key', KEYS, '!KEY.matcher(lines[i]).matches() || ', ''),
    ('a key of one digit', KEYS, ' || lines[i].chars().distinct().count() < MIN_DIFFERENT_DIGITS', ''),
    ('the same key twice', KEYS, 'if (keys.stream().anyMatch(k -> k.prefix().equals(prefix)))', 'if (false)'),
    ('the line is shown', KEYS, 'in line " + (i + 1));\n            }\n            byte[]', 'in line " + (i + 1) + lines[i]);\n            }\n            byte[]'),
    ('nine keys', KEYS, 'MAX_KEYS = 8;', 'MAX_KEYS = 9;'),
    ('a made-up key when the file is missing', KEYS, 'throw refused(file, "is missing or cannot be read");',
     'content = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f".getBytes(StandardCharsets.US_ASCII);'),
    ('the key in the environment', SETTINGS, 'viewed-objects:\n', 'viewed-objects:\n    copy: "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"\n'),
    ('the reason of a failed start not shown', 'spring.factories', ',\\\nio.identivyr.app.core.audit.ViewedObjects$Failure', ''),
    # What a reading leaves
    ('the principal in clear', IDENTITY, 'viewed.object(source, type, nativeId)', 'new Target("observed_object", nativeId)'),
    ('the principal by its source only', IDENTITY, 'viewed.object(source, type, nativeId)', 'new Target("source_system", source)'),
    ('the neighbours by their source only', GRAPH, 'viewed.object(question.source(), question.object().type(), question.object().nativeId())', 'new Target("source_system", question.source())'),
    ('the identity in clear', IDENTITY, 'viewed.identity(id)', 'new Target("identity", id)'),
    ('the identity of the history in clear', HISTORY, 'viewed.identity(id)', 'new Target("identity", id)'),
    ('the source of the principal not recorded', IDENTITY, 'source.ifPresent(s -> payload.put("source", s));', ''),
    ('the source of the neighbours not recorded', GRAPH, '                .put("source", question.source())\n                .put("limit"', '                .put("limit"'),
    ('how many neighbours there are', GRAPH, '                .put("returned", page.returned())\n', '                .put("returned", page.returned())\n                .put("matching", page.body().get("matching").toString())\n'),
    # No answer without its record
    ('an unknown principal without its record', *best_effort(IDENTITY, 'token, EVENT_TYPE, view.target(), view.payload()\n                    .put("result", "unknown-principal")')),
    ('an unknown identity without its record', *best_effort(IDENTITY, 'token, EVENT_TYPE, view.target(), view.payload()\n                    .put("result", "unknown-identity")')),
    ('too large without its record', *best_effort(IDENTITY, 'token, EVENT_TYPE, view.target(), view.payload()\n                .put("result", "refused")')),
    ('an unknown person without its record', *best_effort(HISTORY, 'token, IdentityController.EVENT_TYPE, target, Payload.builder().put("view", "history")\n')),
    ('a history that disagrees without its record', *best_effort(HISTORY, 'token, IdentityController.EVENT_TYPE, target, Payload.builder().put("view", "history").put("result", "refused")')),
    ('no neighbours without its record', *best_effort(GRAPH, 'token,')),
    ('a refusal recorded as a success', WRITER, 'append(actor, eventType, target, Outcome.FAILURE, payload, request);\n    }\n\n    private', 'append(actor, eventType, target, Outcome.SUCCESS, payload, request);\n    }\n\n    private'),
    # Who looked
    ('only the kind of the object is compared', STORE, '"target_type = ? AND target_id = ?"', '"target_type = ? AND ? IS NOT NULL"'),
    ('any key fits every row', STORE, '"NOT coalesce(starts_with(target_id, ?), false)", " AND "', '"NOT coalesce(starts_with(target_id, ?), false)", " OR "'),
    ('rows of our keys counted', STORE, '"NOT coalesce(starts_with(target_id, ?), false)"', '"? IS NOT NULL"'),
    ('rows of other keys not counted', SEARCH, 'Long otherKeys = names.isEmpty() ? null : reader.countOtherTargets(', 'Long otherKeys = names.isEmpty() ? null : 0 * reader.countOtherTargets('),
    ('rows that do not say not counted', SEARCH, 'Long.valueOf(reader.countWithPayload(', 'Long.valueOf(0 * reader.countWithPayload('),
    ('rows of the neighbours not counted', SEARCH, 'List.of("\\"view\\":\\"principal\\"", "\\"view\\":\\"neighbours\\"")', 'List.of("\\"view\\":\\"principal\\"")'),
    ('lists counted as readings of one object', STORE, '"strpos(payload, ?) > 0"', '"? IS NOT NULL"'),
    ('the counts ignore the other filters', STORE, '        otherThanTarget(sql, values, search);\n        filter(sql, values, "target_type = ?", targetType);', '        filter(sql, values, "target_type = ?", targetType);'),
    ('the counts go past what was examined', STORE, 'new ArrayList<>(List.of(afterSequence, through))', 'new ArrayList<>(List.of(afterSequence, Long.MAX_VALUE))'),
    ('old rows of every source counted', STORE, 'filter(sql, values, "target_id = ?", targetId);', ''),
    ('other keys of every source counted', STORE, '        filter(sql, values, "0 < strpos(payload, ?)", member);\n', ''),
    ('a refusal for capacity without the source', IDENTITY, 'view.payload().put("result", "busy")', 'Payload.builder().put("view", view.name()).put("result", "busy")'),
    ('the counts start from the beginning', STORE, 'new ArrayList<>(List.of(afterSequence, through))', 'new ArrayList<>(List.of(0L, through))'),
    ('part of an object is searched', SEARCH, 'IdentityController.requireObject(objectSource, objectType, objectNativeId);', 'if (objectNativeId == null || objectSource == null || objectType == null) { objectNativeId = "x"; objectSource = "x"; objectType = "x"; }'),
    ('an object and a kind together', SEARCH, ' || targetType != null || targetId != null)', ')'),
    ('an object and an identity together', SEARCH, 'anObject && objectIdentity != null || ', ''),
    ('who was looked for is recorded', SEARCH, '.put("filters", filters)', '.put("filters", filters).put("object", String.valueOf(objectNativeId))'),
]] + [('nothing', KEYS, 'NAME_BYTES = 8;', 'NAME_BYTES = 4 + 4;', 'survives')]
