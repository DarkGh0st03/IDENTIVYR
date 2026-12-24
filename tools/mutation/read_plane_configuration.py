"""Faults for the names in the configuration of the read plane: what is not read is refused.

Run: mutate_module.py apps/read-plane-app read_plane_configuration.py
"""

FAST = ["io.identivyr.app.readplane.DiscoverCommandTest"]
SLOW = []

D = "DiscoverCommand.java"
T = "killed"

FAULTS = [
    ("nothing is refused", D, "            refuseUnknown(config, type);\n", "", T),
    ("a wrong setting is ignored", D, "settings.contains(name.substring(SETTING.length()))", "true", T),
    ("a wrong name outside the settings is ignored", D, ": PROPERTIES.contains(name);", ": true;", T),
    ("only names with a dot are looked at", D, "            if (!known) {", "            if (!known && name.contains(\".\")) {", T),
    ("only the case is wrong", D, "settings.contains(name.substring(SETTING.length()))",
     "settings.contains(name.substring(SETTING.length()).toLowerCase(java.util.Locale.ROOT))", T),
    ("the setting of another type is accepted", D, "Set<String> settings = SETTINGS.get(type);",
     "Set<String> settings = SETTINGS.get(type) == null ? null : SETTINGS.values().stream().flatMap(Set::stream)"
     ".collect(java.util.stream.Collectors.toSet());", T),
    ("the message has the value", D, '" (the settings of a "', '"=" + config.getProperty(name) + " (the settings of a "', T),
    ("the message has no name", D, '"unknown configuration property " + name + " (', '"unknown configuration property (', T),
    ("the refusal comes after an unknown type", D, "            return; // an unknown type has its own error",
     "            settings = Set.of();", T),
    ("a property of the guide is refused", D, '"delivery.completion-timeout", "discovery.timeout");', '"discovery.timeout");', T),
    ("hr-csv: directory is refused", D, 'Set.of("directory")', "Set.of()", T),
    ("kubernetes: cluster-uid is refused", D, '"cluster-uid", "page-size"', '"page-size"', T),
    ("postgresql: system-identifier is refused", D, '"schemas", "system-identifier",', '"schemas",', T),
    ("active-directory: domain-sid is refused", D, '"base-dns", "domain-sid",', '"base-dns",', T),
    ("active-directory: a name that nothing reads is accepted", D, '"base-dns", "domain-sid",', '"base-dns", "domain-sid", "domain_sid",', T),
]
