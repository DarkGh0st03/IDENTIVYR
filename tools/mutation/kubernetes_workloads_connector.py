"""Deliberate faults in how the Kubernetes connector reads workloads (apps/read-plane-app), for mutate_module.py.

  JAVA_HOME=JDK25 python3 tools/mutation/mutate_module.py apps/read-plane-app tools/mutation/kubernetes_workloads_connector.py

The sources are never modified on disk. Every fault must be KILLED.
"""

W, H, K = "Workload.java", "WorkloadChains.java", "KubernetesConnector.java"
FAST = [
    "io.identivyr.app.readplane.connector.kubernetes.KubernetesWorkloadsTest",
    "io.identivyr.app.readplane.connector.kubernetes.KubernetesConnectorTest",
]
SLOW = []

FAULTS = [
    ("read: a missing account is not marked", W, 'facts.put("service_account_implicit", "true");', "", "killed"),
    ("read: init and ephemeral containers are ignored", W, 'List.of("containers", "initContainers", "ephemeralContainers")', 'List.of("containers")', "killed"),
    ("read: a secret of a variable is ignored", W, 'cited.add("Secret", from.path("secretKeyRef"), "env");', "", "killed"),
    ("read: a map of a variable is ignored", W, 'cited.add("ConfigMap", from.path("configMapKeyRef"), "env");', "", "killed"),
    ("read: a secret of envFrom is ignored", W, 'cited.add("Secret", source.path("secretRef"), "env-from");', "", "killed"),
    ("read: a pull secret is ignored", W, 'cited.add("Secret", pull, "image-pull");', "", "killed"),
    ("read: the secret of a volume is read as another field", W, 'secret.path("secretName")', 'secret.path("name")', "killed"),
    ("read: a claim is ignored", W, 'cited.add(CLAIM, claim.path("claimName"), "volume", false);', "", "killed"),
    ("read: an ephemeral volume is ignored", W, 'cited.add(CLAIM_TEMPLATE, volume.path("name"), "ephemeral-volume", false);', "", "killed"),
    ("read: a path of the node is not said", W, 'facts.put("host_path", "true");', "", "killed"),
    ("read: a projected secret is ignored", W, 'cited.add("Secret", source.path("secret"), "projected-volume");', "", "killed"),
    ("read: the bundle that admission adds counts as a citation", W, "if (!added || ", "if (true || ", "killed"),
    ("read: a token for somebody else is one for the API server", W, 'audience ? "account_volume_audience" : "account_volume"', '"account_volume"', "killed"),
    ("read: the cinder credential is ignored", W, '"cephfs", "cinder", ', '"cephfs", ', "killed"),
    ("read: the csi credential is ignored", W, 'cited.add("Secret", volume.path("csi").path("nodePublishSecretRef"), "volume-credential");', "", "killed"),
    ("read: the azure credential is ignored", W, 'cited.add("Secret", azure.path("secretName"), "volume-credential", false);', "", "killed"),
    ("read: the templates of a stateful set are ignored", W, "if (kind == Kind.STATEFUL_SET) {", "if (false) {", "killed"),
    ("read: one needed citation is optional if another is", W, "a.optional && b.optional", "a.optional || b.optional", "killed"),
    ("read: a wrong name is not said", W, "problem = Optional.of(INVALID_REFERENCE);", "problem = Optional.empty();", "killed"),
    ("read: zero replicas is running", W, "yield !absent(replicas) && replicas.asLong() == 0;", "yield false;", "killed"),
    ("read: a suspended job is running", W, 'case JOB, CRON_JOB -> flag(spec.path("suspend")).orElse(false);', "case JOB, CRON_JOB -> false;", "killed"),
    ("read: a job whose condition is False is finished", W, """
                        && KubernetesApi.text(condition.path("status")).filter("True"::equals).isPresent()""", "", "killed"),
    ("read: a failed pod is still running", W, 'path("phase")).filter(Set.of("Succeeded", "Failed")::contains)', 'path("phase")).filter(Set.of("Succeeded")::contains)', "killed"),
    ("owner: a reference that is not of the controller counts", W, 'if (!flag(reference.path("controller")).orElse(false)) {', "if (false) {", "killed"),
    ("owner: the API group is not looked at", W, "&& !kind.group.equals(group)", "&& false", "killed"),
    ("owner: any pair of kinds counts", W, "if (kind.controls(child) && kind.label.equals(label)) {", "if (kind.label.equals(label)) {", "killed"),
    ("chain: another account is accounted for", H, "!w.finished() && !w.account().equals(top.get().account())", "false", "killed"),
    ("chain: a finished pod of another account is listed", H, "|| !w.finished() && !w.account()", "|| !w.account()", "killed"),
    ("chain: an unread controller is an absent one", H, "if (unread.contains(kind)) {", "if (false) {", "killed"),
    ("chain: the kind of the controller found is not checked", H, "next == null || next.kind() != kind", "next == null", "killed"),
    ("chain: an unusable controller is an absent one", H, "if (!usable(next)) {", "if (false) {", "killed"),
    ("chain: a pod that cites more is not said", H, "differing.add(top.uid());", "", "killed"),
    ("chain: the claims that a stateful set makes count as more", H, "top.kind() == Kind.STATEFUL_SET && r.kind()", "false && r.kind()", "killed"),
    ("chain: the pull secrets of the account count as more", H, 'boolean copied = r.ways()', "boolean copied = false && r.ways()", "killed"),
    ("chain: what still runs is not said", H, "stillRunning.add(top.uid());", "", "killed"),
    ("chain: a suspended job counts as running", H, 'w.kind() == Kind.JOB && !w.facts().containsKey("idle")', "w.kind() == Kind.JOB", "killed"),
    ("chain: a job that runs does not count", H, '|| w.kind() == Kind.JOB && !w.facts().containsKey("idle")', "", "killed"),
    ("chain: a replica set counts without its pods", H, 'w.kind() == Kind.POD || w.kind() == Kind.JOB && ', "", "killed"),
    ("connector: what still runs is said of what runs by itself", K, '&& (w.finished() || facts.containsKey("idle"))', "", "killed"),
    ("connector: a finished job hides the pod it left", K, "(w.finished() || facts.containsKey(\"idle\"))", "facts.containsKey(\"idle\")", "killed"),
    ("connector: what still runs is not said", K, 'facts.put("still_running", "true");', "", "killed"),
    ("read: an item of another namespace is taken", W, '|| !KubernetesApi.text(metadata.path("namespace")).equals(Optional.of(namespace))', "", "killed"),
    ("read: any config map of the admission volume is left out", W, 'if (!added || !KubernetesApi.text(map.path("name")).equals(Optional.of("kube-root-ca.crt")))', "if (!added)", "killed"),
    ("chain: the token that a pod keeps is not said", H, "mounting.add(top.uid());", "", "killed"),
    ("chain: any token volume of the template is one of the API server", H, 'if (template.facts().containsKey("account_volume")) {', "if (false) {", "killed"),
    ("chain: the token of a revision is told", H, "if (template.isRevision()) {", "if (false) {", "killed"),
    ("chain: the template does not decide", H, "return Boolean.parseBoolean(automount);", "", "killed"),
    ("chain: the account does not decide", H, "account != null && account.mountsToken()", "account != null", "killed"),
    ("chain: an account that was not read mounts it", H, "account != null && account.mountsToken()", "account == null || account.mountsToken()", "killed"),
    ("connector: an account that says nothing does not mount it", K, "asBoolean(true)", "asBoolean(false)", "killed"),
    ("connector: the token that a pod keeps is not said", K, 'facts.put("pods_account_volume", "true");', "", "killed"),
    ("connector: the setting is on when missing", K, 'configuration.setting("workloads").map(String::strip).orElse("false")', 'configuration.setting("workloads").map(String::strip).orElse("true")', "killed"),
    ("connector: any other word turns the setting off", K, 'default -> throw ConnectorException.configuration("setting.invalid-workloads");', "default -> false;", "killed"),
    ("connector: the workloads may take all the time", K, "now.plus(Duration.between(now, deadline).dividedBy(2))", "deadline", "killed"),
    ("connector: a cluster that changed is not noticed", K, 'return new WorkloadReads(Map.of(), Optional.of(new Failure(ErrorClass.INVALID_SOURCE_DATA, "kubernetes.cluster-changed")));', "return new WorkloadReads(out, Optional.empty());", "killed"),
    ("connector: a denied list is complete", K, """            if (!unread.isEmpty()) {
                partial(p, types);
            }""", "", "killed"),
    ("connector: nothing read is not a failure", K, """            if (lists.isEmpty()) {
                fail(p, types);
                return;
            }""", "", "killed"),
    ("connector: pods without a readable controller are silent", K, 'problems.add(Problem.at(ErrorClass.INVALID_SOURCE_DATA, "kubernetes.controllers-not-read", at));', "", "killed"),
    ("connector: a lost citation leaves the entry complete", K, "partial(p, WORKLOAD_REFERENCE, CITES);", "", "killed"),
    ("connector: a lost citation is not said on the workload", K, 'facts.put("citations_incomplete", "true");', "", "killed"),
    ("connector: a pod that cites more is not said on the workload", K, 'facts.put("pods_differ", "true");', "", "killed"),
    ("connector: the entries claim a point in time", K, """                state(p, t).weaken(ConsistencyClass.FUZZY);
            }
            if (found.failure()""", """            }
            if (found.failure()""", "killed"),
    ("connector: no link to the account", K, "if (accounts != null && accounts.containsKey(w.account())) {", "if (false) {", "killed"),
    ("connector: two workloads with one UID are both kept", K, 'chains.repeated(w) ? Optional.of("kubernetes.duplicate-uid") : w.problem()', "w.problem()", "killed"),
]
