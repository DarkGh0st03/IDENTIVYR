"""Deliberate faults in the part `resources` of the declarations (modules/governance), for mutate_module.py.

  JAVA_HOME=JDK25 python3 tools/mutation/mutate_module.py governance tools/mutation/declared_resources.py

The sources are never modified on disk. Every fault must be KILLED.
"""

D = "ResourceDecoder.java"
FAST = ["io.identivyr.governance.DeclaredResourcesTest", "io.identivyr.governance.DeclarationsTest"]
SLOW = []

FAULTS = [
    ("a source outside the perimeter is accepted", D, "if (!cluster && !server) {", "if (false) {", "killed"),
    ("a secret of a database server is accepted", D, 'boolean cluster = clusters.contains(source) && (CITED.contains(type) || type.equals("k8s.namespace"));', "boolean cluster = true;", "killed"),
    ("an unknown class is accepted", D, "if (!CLASSES.contains(value)) {", "if (false) {", "killed"),
    ("no class is accepted", D, "if (classes.isEmpty()) {", "if (false) {", "killed"),
    ("ordinary and critical together are accepted", D, "if (classes.contains(DeclaredResource.ORDINARY) && classes.size() > 1) {", "if (false) {", "killed"),
    ("the same resource twice is accepted", D, "seen.add(List.of(source, type, place, name)) ? null : name", "null", "killed"),
    ("the namespace does not make two secrets different", D, "seen.add(List.of(source, type, place, name))", "seen.add(List.of(source, type, name))", "killed"),
]
