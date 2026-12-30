"""Deliberate faults in the reader behind workloads-report (modules/access), for mutate_module.py.

  JAVA_HOME=JDK25 python3 tools/mutation/mutate_module.py access tools/mutation/kubernetes_workloads_access.py

The sources are never modified on disk. Every fault must be KILLED.
"""

R = "KubernetesWorkloads.java"
FAST = ["io.identivyr.access.kubernetes.KubernetesWorkloadsTest"]
SLOW = []

FAULTS = [
    ("reading: a type that was not asked for counts", R, "|| Boolean.FALSE.equals(entry.requestedByLatestAttempt())", "", "killed"),
    ("reading: an old collection is as good as a new one", R, "entry.freshness().state() == FreshnessState.FRESH ? WHOLE", "true ? WHOLE", "killed"),
    ("reading: a part is the whole", R, "case PARTIAL -> IN_PART;", "case PARTIAL -> WHOLE;", "killed"),
    ("doubt: a namespace that was not read whole raises none", R, 'out.add("citations-not-read-whole-and-recently");', "", "killed"),
    ("doubt: a pod that cites more raises none", R, 'out.add("a-pod-cites-more-than-its-workload");', "", "killed"),
    ("doubt: a revision raises none", R, 'out.add("a-replica-set-of-a-deployment-is-not-read-further");', "", "killed"),
    ("an object without its facts is passed over in silence", R, "unreadable.add(o);", "", "killed"),
    ("what was not seen again is not counted", R, "notSeen.merge(o.partition(), 1, Integer::sum);", "", "killed"),
    ("a citation of an earlier run stays", R, """
                    && o.latestObservation().runId().equals(w.item().latestObservation().runId())) {""", ") {", "killed"),
    ("an account that was not observed is left out", R, "users.keySet().forEach(k -> accounts.putIfAbsent(k, null));", "accounts.keySet().removeIf(k -> false);", "killed"),
    ("nobody seen is nobody, however it was read", R, ": !whole ? Conclusion.NOT_DETERMINABLE", ": false ? Conclusion.NOT_DETERMINABLE", "killed"),
    ("a workload that does not run is a use", R, "own.stream().anyMatch(w -> w.state() == State.RUNNING || w.state() == State.STILL_RUNNING)", "!own.isEmpty()", "killed"),
    ("what a stopped workload started is not a use", R, " || w.state() == State.STILL_RUNNING", "", "killed"),
    ("what still runs is not told apart", R, 'flag(o, "still_running") ? State.STILL_RUNNING : ', "", "killed"),
    ("a finished workload runs", R, 'flag(o, "finished") ? State.FINISHED : ', "", "killed"),
    ("the token of a revision is guessed", R, "revision ? Token.NOT_DETERMINABLE : token", "token", "killed"),
    ("a revision looks as if it had been read whole", R, 'revision || flag(o, "citations_incomplete")', 'flag(o, "citations_incomplete")', "killed"),
    ("a citation that could not be read is not said", R, 'revision || flag(o, "citations_incomplete")', "revision", "killed"),
    ("a pod follows its account", R, 'if ("Pod".equals(kind)) {', "if (false) {", "killed"),
    ("a template does not follow its account", R, 'automount = fact(account, "automount");', 'automount = "true";', "killed"),
    ("the token of an unknown account is mounted", R, "return Token.NOT_DETERMINABLE;", "return Token.MOUNTED;", "killed"),
    ("a token for somebody else is no token", R, "? Token.CUSTOM_AUDIENCE : Token.NOT_MOUNTED", "? Token.NOT_MOUNTED : Token.NOT_MOUNTED", "killed"),
    ("the secrets that the account lists lead to nobody", R, 'fact(item, "referenced_objects") == null ? List.of()', 'true ? List.of()', "killed"),
]
