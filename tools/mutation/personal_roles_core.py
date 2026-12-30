"""Faults for the PostgreSQL roles that are declared to be a person's (ADR-051 point 21), in what the core stores and shows.

  IDV_LAB_PREBUILT_IMAGES=1 mutate_module.py apps/core-app tools/mutation/personal_roles_core.py   # two PostgreSQL per fault
"""

P = "io.identivyr.app.core."
FAST = [P + "governance.OwnersTextTest"]
SLOW = [P + "projection.OwnersReportIT", P + "projection.GovernanceApiIT", P + "projection.LoginRolesIT"]

G, O, X = "GovernanceDocuments.java", "OwnersReport.java", "OwnersText.java"


def k(name, file, old, new):
    return (name, file, old, new, "killed")


KIND = 'case PersonalRoleWithoutPerson d -> map("kind", "personal-role-without-person", "problem", d.problem().name(),\n                    "declaredPerson", ref(d.declaredPerson()));'

FAULTS = [
    k("the finding has the kind of a missing owner", G, '"personal-role-without-person"', '"no-valid-owner"'),
    k("the finding does not say the problem", G, KIND, KIND.replace("d.problem().name()", "null")),
    k("the finding does not say the person", G, KIND, KIND.replace("ref(d.declaredPerson())", "null")),
    k("the person is called an owner", G, KIND, KIND.replace('"declaredPerson"', '"declaredOwner"')),
    k("the JSON row has no person", O, 'm.put("declared_person", e.person().map(p -> p.nativeId()).orElse(null));', 'm.put("declared_person", null);'),
    k("the JSON row has the person as the owner", O, 'm.put("declared_owner", e.owner().map(o -> o.nativeId()).orElse(null));', 'm.put("declared_owner", e.owner().or(e::person).map(o -> o.nativeId()).orElse(null));'),
    k("the JSON declaration has no person", O, 'm.put("declared_person", d.person().map(p -> p.nativeId()).orElse(null));', 'm.put("declared_person", null);'),
    k("nobody says that the link is only declared", O, '            "a PostgreSQL role is this person\'s only because the declarations say so; nobody verified it, and it is not a correlation",\n', ""),
    k("nobody says that a role may be personal and of nobody", O, '            "a PostgreSQL role that the declarations call personal without saying whose it is is not here",\n', ""),
    k("nobody says that the accounts are not here", O, ',\n            "the directory accounts that this person holds are not here, unless the declarations name the person as their owner"', ""),
    k("the text calls a person's role one without an owner", X, '(e.person().isPresent() ? "NO SUCH PERSON NOW: " : "NO VALID OWNER: ")', '"NO VALID OWNER: "'),
    k("the text calls every violation one of a person", X, '(e.person().isPresent() ? "NO SUCH PERSON NOW: " : "NO VALID OWNER: ")', '"NO SUCH PERSON NOW: "'),
    k("the text does not show the person", X, '.or(() -> person.map(p -> safe(p.nativeId()) + " (declared personal)"))', ""),
    k("the text confuses the person with an owner", X, ' + " (declared personal)"', ""),
    k("the text shows the person as written", X, 'safe(p.nativeId()) + " (declared', 'p.nativeId() + " (declared'),
    k("the text does not say what one person's part has", X, ' is declared to answer for, and the login roles declared to be theirs', ' is declared to answer for'),
]
