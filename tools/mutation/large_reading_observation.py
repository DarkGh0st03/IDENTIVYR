"""Deliberate faults in the states that the items of one run have in common (modules/observation), for mutate_module.py.

  JAVA_HOME=JDK25 python3 tools/mutation/mutate_module.py observation tools/mutation/large_reading_observation.py

The sources are never modified on disk. Every fault must be KILLED.
"""

P = "ProjectionRules.java"
FAST = ["io.identivyr.observation.projection.ProjectionSharingTest"]
SLOW = []

T = "killed"
FAULTS = [
    ('shared: the items of every run', P, 'o.lastRunId(), o.lastUncertainties(), o.lastRunConnectorInstance()',
     'null, o.lastUncertainties(), o.lastRunConnectorInstance()', T),
    ('shared: the uncertainties are those of another', P, 'o.lastRunId(), o.lastUncertainties(), o.lastRunConnectorInstance()',
     'o.lastRunId(), Set.of(), o.lastRunConnectorInstance()', T),
    ('shared: a relationship by the entry of an object', P, 'new EntryKey(r.partition(), Kind.RELATIONSHIP, r.type())',
     'new EntryKey(r.partition(), Kind.OBJECT, r.type())', T),
    ('shared: an end that was not read is resolved', P, 'return new EndpointState(type, nativeId, false, null, null, null);',
     'return new EndpointState(type, nativeId, true, null, null, null);', T),
    ('shared: the ends change places', P, 'from.orElseGet(() -> unresolved(r.fromType(), r.fromNativeId()))',
     'to.orElseGet(() -> unresolved(r.fromType(), r.fromNativeId()))', T),
]
