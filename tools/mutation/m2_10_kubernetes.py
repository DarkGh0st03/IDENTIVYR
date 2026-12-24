"""M2-10: deliberate faults in the potential access of Kubernetes: direction, namespace, precedence, what is a step, what is not known, accounts.

One survives because it changes nothing today: the direct evaluator gives a DENIED no limits, so there are none to drop.
"""
D0 = 'modules/access/src/main/java/io/identivyr/access/kubernetes/'
E = D0 + 'potential/KubernetesPotentialEvaluator.java'
F = D0 + 'KubernetesFacts.java'

EQUIVALENT = {'limits of the direct answer dropped'}

M = [(name, file, old, new, 'survives' if name in EQUIVALENT else 'killed') for name, file, old, new in [
    # Direction and namespace
    ('ability asked about the account', E, 'namespace, name).askedFor(source, subject), facts, ofSubject, work)', 'namespace, name).askedFor(source, ACCOUNT + namespace + ":" + name), facts, ofAccount, work)'),
    ('access asked about the subject', E, 'query.subject().ref().type(), account)), query.action()', 'query.subject().ref().type(), subject)), query.action()'),
    ('halves of the witness exchanged', E, 'joined(name, can.witness(), has.witness())', 'joined(name, has.witness(), can.witness())'),
    ('pods created anywhere', E, 'may("create", "pods", namespace, null)', 'may("create", "pods", "a", null)'),
    ('pods created only in every namespace', E, 'may("create", "pods", namespace, null)', 'may("create", "pods", null, null)'),
    ('account of another namespace', E, 'ACCOUNT + namespace + ":" + name;\n                if (account', 'ACCOUNT + "a:" + name;\n                if (account'),
    ('impersonation without the name', E, 'denied(anybody) ? null : may("impersonate", "serviceaccounts", namespace, name)', 'anybody'),
    # What is a step
    ('managing pods is a step', E, 'may("create", "pods"', 'may("update", "pods"'),
    ('managing accounts is a step', E, 'may("create", "pods"', 'may("create", "serviceaccounts"'),
    ('managing accounts impersonates', E, ': may("impersonate", "serviceaccounts", namespace, name)', ': may("update", "serviceaccounts", namespace, name)'),
    ('no step by a pod', E, '                step(CREATE_POD_AS, pods, account, access);\n', ''),
    ('no step by impersonation', E, '                step(IMPERSONATE, as, account, access);\n', ''),
    ('step to itself', E, 'if (account.equals(subject)) {', 'if (false) {'),
    ('either half is enough', E, 'if (denied(ability) || denied(access)) {', 'if (denied(ability) && denied(access)) {'),
    ('nothing in a namespace without pods', E, 'if (denied(pods) && denied(anybody)) {', 'if (denied(pods)) {'),
    ('nothing in a namespace without impersonation', E, 'if (denied(pods) && denied(anybody)) {', 'if (denied(anybody)) {'),
    ('nothing for an account without impersonation', E, 'if (denied(pods) && denied(as)) {', 'if (denied(as)) {'),
    ('nothing for an account without pods', E, 'if (denied(pods) && denied(as)) {', 'if (denied(pods)) {'),
    # One impersonated identity in a request, and accounts that do not exist
    ('impersonation leads to impersonation', E, 'verb.equals("impersonate") || verb.startsWith("impersonate:") || verb.startsWith("impersonate-on:")', 'false'),
    ('constrained impersonation forgotten', E, ' || verb.startsWith("impersonate:")', ''),
    ('impersonation on something forgotten', E, ' || verb.startsWith("impersonate-on:")', ''),
    ('no step at all to an impersonation', E, 'names.forEach((namespace, all) -> namespace(namespace, all, accounts.gaps().getOrDefault(namespace, Set.of())));', 'if (!impersonation) names.forEach((namespace, all) -> namespace(namespace, all, accounts.gaps().getOrDefault(namespace, Set.of())));'),
    ('impersonation by a name that nothing has', E, 'if (found.isEmpty() && !impersonation) {', 'if (found.isEmpty()) {'),
    ('no account without a name', E, 'if (found.isEmpty() && !impersonation) {', 'if (false) {'),
    ('accounts that nothing names before the others', E, 'if (found.isEmpty() && !impersonation) {', 'if (!impersonation) {'),
    ('only the names of rules', E, '            names.add(ANY_NAME);\n', ''),
    ('only any name', E, 'new TreeSet<>(impersonable)', 'new TreeSet<>()'),
    ('a pod as nobody', E, 'step(IMPERSONATE, may("impersonate", "serviceaccounts", namespace, name), account, accessOf(account));', 'step(CREATE_POD_AS, may("create", "pods", namespace, null), account, accessOf(account)); step(IMPERSONATE, may("impersonate", "serviceaccounts", namespace, name), account, accessOf(account));'),
    ('nobody without asking for the name', E, 'step(IMPERSONATE, may("impersonate", "serviceaccounts", namespace, name), account, accessOf(account));', 'step(IMPERSONATE, may("impersonate", "serviceaccounts", namespace, null), account, accessOf(account));'),
    ('no bound of names', E, 'if (++supposed > maxAccounts) {', 'if (false) {'),
    # Precedence and what a Potential says
    ('potential before confirmed', E, 'if (now instanceof Confirmed c) {', 'if (now instanceof Confirmed c && facts.serviceAccounts().users().isEmpty()) {'),
    ('potential only from denied', E, 'if (!found.isEmpty()) {', 'if (!found.isEmpty() && now instanceof Denied) {'),
    ('potential only from unknown', E, 'if (!found.isEmpty()) {', 'if (!found.isEmpty() && now instanceof Unknown) {'),
    ('groups supposed of the account', E, 'KubernetesRbacEvaluator.VERSION, Map.of());', 'KubernetesRbacEvaluator.VERSION, null);'),
    ('preconditions exchanged', E, 'return step.equals(CREATE_POD_AS)', 'return !step.equals(CREATE_POD_AS)'),
    ('existence not open', E, ', Condition.of("service-account-exists", account))', ')'),
    ('admission not open', E, 'Condition.of("pod-admitted", account), ', ''),
    ('switch as observed', E, 'has.steps().getFirst().from(), Applicability.UNCERTAIN', 'has.steps().getFirst().from(), Applicability.CONTEMPORARY'),
    ('assumptions preferred', E, '.<Potential>comparingLong(p -> count(p, s -> s.kind() == StepKind.ASSUMPTION))', '.<Potential>comparingLong(p -> -count(p, s -> s.kind() == StepKind.ASSUMPTION))'),
    # What is not known
    ('undecided steps not named', E, 'forEach(r -> undecided(name, account, r))', 'forEach(r -> { })'),
    ('undecided steps not named in a denial', E, '                    limits.addAll(undecided);\n', ''),
    ('undecided steps not named in an unknown', E, '                    reasons.addAll(undecided);\n', ''),
    ('limits of the direct answer dropped', E, 'new TreeSet<>(d.limits())', 'new TreeSet<>()'),
    ('reasons of the direct answer dropped', E, 'new TreeSet<>(u.reasons())', 'new TreeSet<>()'),
    ('residual dropped', E, 'reasons, u.residual(), provenance', 'reasons, Set.of(), provenance'),
    ('paths not modelled not named', E, '                    OTHER_PATHS.forEach(p -> limits.add(new Reason(NOT_MODELLED, p)));\n', ''),
    ('one path not named', E, '"token-request", ', ''),
    ('accounts not observed not named', E, 'if (!gaps.isEmpty()) {', 'if (false) {'),
    ('gaps named without an access', E, '!denied(pods) && !denied(accessOf(ACCOUNT + namespace + ":" + ANY_OTHER))', '!denied(pods)'),
    ('gaps named for what may not be done', E, '!denied(pods) && !denied(accessOf(', '!denied(accessOf('),
    ('namespaces without a named account skipped', E, '            accounts.namespaces().forEach(n -> names.put(n, new ArrayList<>()));\n', ''),
    ('no bound of what is named', E, 'undecided.size() < MAX_NAMED ? r : new Reason("more-reasons", NOT_DECIDED)', 'r'),
    # Bounds and provenance
    ('no bound of accounts', E, 'accounts.users().size() > maxAccounts', 'false'),
    ('bound one too low', E, 'accounts.users().size() > maxAccounts', 'accounts.users().size() >= maxAccounts'),
    ('bound may be zero', E, 'if (maxAccounts < 1) {', 'if (false) {'),
    ('any provenance', E, '!provenance.evaluator().equals(NAME) || !provenance', 'false && !provenance'),
    # The accounts of the facade
    ('accounts of bindings not known', F, 'case "ServiceAccount" -> accountUser(s.namespace(), s.name());', 'case "ServiceAccount" -> { }'),
    ('observed accounts not known', F, '            accountUser(namespace, facts(o).get("name"));', '            facts(o);'),
    ('accounts named as users not known', F, '                    accountUser(parts[0], parts[1]);\n', ''),
    ('namespaces of groups not known', F, '                if (NAMESPACE_NAME.matcher(namespace).matches()) {', '                if (false) {'),
    ('impossible namespaces of groups', F, '                if (NAMESPACE_NAME.matcher(namespace).matches()) {', '                if (true) {'),
    ('names of rules not known', F, '.forEach(impersonable::add);', '.forEach(n -> { });'),
    ('impossible names of rules', F, '.filter(n -> ACCOUNT_NAME.matcher(n).matches())', ''),
    ('names of any rule', F, '.filter(RbacRule::impersonatesAccounts)', ''),
    ('observed namespaces not known', F, '            namespaces.add(p.substring("namespace:".length()));\n', ''),
    ('impossible account names', F, ' && ACCOUNT_NAME.matcher(name).matches()', ''),
    ('impossible namespaces', F, ' && NAMESPACE_NAME.matcher(namespace).matches()', ''),
    ('list of accounts taken as complete', F, '                gap(p.substring("namespace:".length())).addAll(why);\n', ''),
    ('account without a name not told', F, '            gap(namespace).add(new Reason("facts-not-readable", o.type() + "/" + o.nativeId()));\n', ''),
]]
