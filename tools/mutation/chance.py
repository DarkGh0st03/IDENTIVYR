"""Deliberate faults for the tests that look for observed content in the audit and in the log, for mutate.py.

  JAVA_HOME=JDK25 python3 tools/mutation/mutate.py . tools/mutation/chance.py 3 -pl apps/core-app -am verify -Dtest=ChanceTest \
      '-Dit.test=IdentityApiIT,RowAccessApiIT' -Dsurefire.failIfNoSpecifiedTests=false -Dfailsafe.failIfNoSpecifiedTests=false

Needs Docker. A leak stays detected although the digests, the instants and the number of the process are taken out of the text first.
"""
MAIN = 'apps/core-app/src/main/java/io/identivyr/app/core/api/'
ACCESS, IDENTITY = MAIN + 'AccessController.java', MAIN + 'IdentityController.java'
TEST = 'apps/core-app/src/test/java/io/identivyr/app/core/projection/Chance.java'
ANSWERED = '                    .put("questionDigest", question.digest())\n'
FAILED = 'payload.put("domain", question.domainName()).put("questionDigest", question.digest());'
NUMBER = '(question instanceof io.identivyr.app.core.access.AccessQuestion q ? q.normalised().toString() : "")'
IDENTITIES = 'r.identities().toString().substring(0, Math.min(200, r.identities().toString().length()))'

M = [(n, f, a, b, 'killed') for n, f, a, b in [
    ('question-in-the-audit', ACCESS, ANSWERED, ANSWERED + '                    .put("question", ' + NUMBER + ')\n'),
    ('question-behind-the-digest', ACCESS, ANSWERED, ANSWERED.replace('question.digest()', 'question.digest() + ' + NUMBER)),
    ('question-in-the-audit-of-a-refusal', ACCESS, FAILED, FAILED + '\n            payload.put("question", ' + NUMBER + ');'),
    ('question-in-the-log', ACCESS, '            Document answer = evaluator.apply(question);\n',
     '            Document answer = evaluator.apply(question);\n            LOG.info("Asked {}", ' + NUMBER + ');\n'),
    ('employee-in-the-audit', IDENTITY, '                .put("contentDigest", r.contentDigest())\n',
     '                .put("contentDigest", r.contentDigest())\n                .put("identities", ' + IDENTITIES + ')\n'),
    ('digests-stay', TEST, '[0-9a-f]{64}"', '[0-9a-f]{65}"'),
    ('whatever-looks-like-a-digest-goes', TEST, '[0-9a-f]{64}"', '[0-9a-f]+"'),
    ('instants-stay', TEST, '[0-9]{1,9})?Z"', '[0-9]{1,6})?Z"'),
    ('what-stands-beside-goes', TEST, '(?![0-9A-Za-z])");', '[0-9A-Za-z]*");'),
    ('process-in-json-stays', TEST, '(?<=\\"pid\\":)', '(?<=\\"PID\\":)'),
    ('process-in-the-message-stays', TEST, '(?<=with PID )', '(?<=with pid )'),
]]
