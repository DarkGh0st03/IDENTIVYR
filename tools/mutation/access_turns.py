"""M2-11: deliberate faults in the turns of the questions about access, for mutate.py.

  JAVA_HOME=JDK25 python3 tools/mutation/mutate.py . tools/mutation/access_turns.py 3 -pl apps/core-app -am verify \\
      -Dtest='EvaluationTurnsTest' -Dit.test=AccessTurnsIT

Needs Docker: what concerns the connection and the core is found through HTTP.
"""
C = 'apps/core-app/src/main/java/io/identivyr/app/core/'
TURNS, SERVICE, WIRING = C + 'access/EvaluationTurns.java', C + 'access/AccessEvaluationService.java', C + 'access/AccessApiConfiguration.java'
API, PRESENCE = C + 'api/AccessController.java', C + 'api/CallerPresence.java'

M = [(n, f, a, b, 'killed') for n, f, a, b in [
    # Order
    ('last-comes-first', TURNS, 'line.pollFirst()', 'line.pollLast()'),
    ('free-while-handed-on', TURNS, '            first.turn = true;', '            taken = false;\n            first.turn = true;'),
    ('takes-a-taken-place', TURNS, '            if (!taken) {', '            if (!taken || line.isEmpty()) {'),
    # Limits
    ('line-without-limit', TURNS, 'line.size() >= maxWaiting || ', ''),
    ('account-without-limit', TURNS, ' || line.stream().anyMatch(w -> w.account.equals(asker.account()))', ''),
    ('one-account-for-all', API, 'String.valueOf(token.getSubject())', '"someone"'),
    ('wait-without-limit', TURNS, 'if (left <= 0) {', 'if (left == Long.MIN_VALUE) {'),
    # Whoever does not wait any more
    ('gone-keeps-waiting', TURNS, 'if (!present || closed) {', 'if (closed) {'),
    ('gone-is-noticed-only-at-the-turn', TURNS, 'Math.min(left, CHECK.toNanos())', 'left'),
    ('turn-of-a-gone-one-is-lost', TURNS, 'if (!line.remove(waiting)) {', 'if (!line.remove(waiting) && maxWaiting < 0) {'),
    ('interruption-lost', TURNS, '            Thread.currentThread().interrupt();\n', ''),
    ('failure-stays-in-the-line', TURNS, '        } finally {\n            if (!entered) {\n                giveUp(waiting);\n            }\n        }\n        return entered;',
     '        }\n        if (!entered) {\n            giveUp(waiting);\n        }\n        return entered;'),
    ('presence-not-asked', API, 'CallerPresence.of(request)', '() -> true'),
    ('any-byte-is-the-end', PRESENCE, 'connection.getAvailable() == 1', 'connection.getAvailable() > 0'),
    # The core
    ('stop-does-not-end-the-wait', WIRING, 'return stopping -> service.stopWaiting();', 'return stopping -> { };'),
    ('forward-never-waits', SERVICE, 'T answer = inPlace(turns.enter(asker), work)', 'T answer = inPlace(turns.tryEnter(), work)'),
]]
