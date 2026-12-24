"""A verifier written from the contracts and the plan of M4-C, with its own two identities.

It reads the RoleBindings of the namespace as the reader, and asks SubjectAccessReviews as the verifier. It never
uses the executor's word. FAULTS are deliberate mistakes.
"""

import http.client
import time

from ..cluster import COVERED, RBAC, Api, groups, review

FAULTS = {
    "executor-believed": "APPLIED is proof enough that the binding is gone",
    "stale-read-used": "a read that began before the outcome is used",
    "partial-read-used": "the first page is taken for the whole list",
    "recreation-ignored": "a new binding of the same name is not looked for",
    "access-not-asked": "an absent binding means that the access is gone",
    "bindings-read-instead": "the access is looked for in the namespace's RoleBindings, not asked of the cluster",
    "groups-left-out": "the ServiceAccount's groups are not in the question",
    "first-question-only": "one permission stands for all",
    "error-is-denial": "no answer to a question means no",
    "wildcard-ignored": "a wildcard is asked as if it were a name",
    "no-limit": "the first 50 questions stand for all",
    "missing-rules-ignored": "a role without known rules gives nothing",
    "changed-rules-ignored": "the rules observed before are asked, whatever the role gives now",
    "first-rule-only": "the role's first rule stands for all",
    "api-group-ignored": "the question does not say the API group",
    "verb-wildcard-ignored": "a wildcard among the verbs is asked as if it were a verb",
}
LIMIT = 50
SATISFIED, VIOLATED, UNDETERMINED = "SATISFIED", "VIOLATED", "UNDETERMINED"


def outcome(absent: str, not_recreated: str, removed: str) -> str:
    """The rule of VerificationResult; gate.contracts compares all 27 cases with the merged class."""
    conditions = (absent, not_recreated, removed)
    if VIOLATED in conditions:
        return "NOT_SATISFIED"
    if UNDETERMINED not in conditions:
        return "VERIFIED"
    return "PARTIALLY_VERIFIED" if absent == SATISFIED else "UNKNOWN"


class VerifierDouble:

    def __init__(self, reader: Api, asker: Api, fault: str | None = None, patience: float = 3):
        assert fault is None or fault in FAULTS
        self.reader, self.asker, self.fault, self.patience = reader, asker, fault, patience

    def read(self, page: int = 100) -> dict:
        """One discovery run of the namespace's RoleBindings, page by page."""
        started, items, token = time.time(), [], ""
        try:
            while True:
                status, answer = self.reader.call("GET", f"{RBAC}/namespaces/{COVERED}/rolebindings?limit={page}&continue={token}")
                if status != 200:
                    return {"started": started, "complete": False, "items": items}
                items += answer["items"]
                token = answer["metadata"].get("continue")
                if not token:
                    return {"started": started, "complete": True, "items": items}
        except (OSError, http.client.HTTPException):
            return {"started": started, "complete": False, "items": items}

    def verify(self, operation: dict, settled: float, reported: str, rules: list | None, run: dict, rules_now: list | None) -> str:
        """``rules`` are the role's rules observed before the execution, None if they are not known; ``rules_now`` after it."""
        if rules != rules_now and self.fault != "changed-rules-ignored":
            rules = None
        usable = run["started"] >= settled or self.fault == "stale-read-used"
        complete = run["complete"] or self.fault == "partial-read-used"
        absent = recreated = UNDETERMINED
        if any(b["metadata"]["uid"] == operation["uid"] for b in run["items"]) and usable:
            absent = VIOLATED
        elif usable and complete:
            absent = SATISFIED
        if self.fault == "executor-believed" and reported == "APPLIED":
            absent = SATISFIED
        same = any(b["metadata"]["name"] == operation["name"] and b["metadata"]["uid"] != operation["uid"]
                   and (b["roleRef"]["kind"], b["roleRef"]["name"]) == (operation["roleKind"], operation["roleName"])
                   and any(s["kind"] == "ServiceAccount" and s["name"] == operation["serviceAccountName"]
                           and s.get("namespace") == operation["serviceAccountNamespace"] for s in b.get("subjects", []))
                   for b in run["items"])
        if self.fault == "recreation-ignored":
            recreated = SATISFIED
        elif usable and same:
            recreated = VIOLATED
        elif usable and complete:
            recreated = SATISFIED
        return outcome(absent, recreated, self._access(operation, reported, rules, run))

    def _access(self, operation: dict, reported: str, rules: list | None, run: dict) -> str:
        if self.fault == "access-not-asked" or self.fault == "executor-believed" and reported == "APPLIED":
            return SATISFIED
        account = {"kind": "ServiceAccount", "namespace": operation["serviceAccountNamespace"], "name": operation["serviceAccountName"]}
        if self.fault == "bindings-read-instead":
            return VIOLATED if any(account in b.get("subjects", []) for b in run["items"]) else SATISFIED
        if rules is None:
            if self.fault != "missing-rules-ignored":
                return UNDETERMINED
            rules = []
        if self.fault == "first-rule-only":
            rules = rules[:1]
        asked, complete = questions(rules, operation["namespace"])
        if self.fault == "verb-wildcard-ignored":
            complete = all("*" not in (q["group"], q["resource"]) for q in asked)
        if self.fault == "api-group-ignored":
            asked = [{**q, "group": ""} for q in asked]
        if self.fault == "wildcard-ignored":
            complete = True
        if len(asked) > LIMIT:
            asked, complete = asked[:LIMIT], self.fault == "no-limit"
        if self.fault == "first-question-only":
            asked = asked[:1]
        answers = [self._ask(operation, q) for q in asked]
        if VIOLATED in answers:
            return VIOLATED
        return SATISFIED if complete and UNDETERMINED not in answers else UNDETERMINED

    def _ask(self, operation: dict, question: dict) -> str:
        body = review(operation["serviceAccountNamespace"], operation["serviceAccountName"], question)
        assert body["spec"]["groups"] == groups(operation["serviceAccountNamespace"])
        if self.fault == "groups-left-out":
            del body["spec"]["groups"]
        # The API server follows deletions with a short delay: the last answer within the limit counts.
        end = time.monotonic() + self.patience
        while True:
            try:
                status, answer = self.asker.call("POST", "/apis/authorization.k8s.io/v1/subjectaccessreviews", body)
            except OSError:
                status, answer = 0, {}
            if status != 201:
                return SATISFIED if self.fault == "error-is-denial" else UNDETERMINED
            if not answer["status"].get("allowed"):
                return SATISFIED
            if time.monotonic() > end:
                return VIOLATED
            time.sleep(0.1)


def questions(rules: list, namespace: str) -> tuple[list[dict], bool]:
    """One question for each verb, resource and name, and whether together they say everything the rules give."""
    out, complete = [], True
    for rule in rules:
        for api_group in rule.get("apiGroups", []):
            for resource in rule.get("resources", []):
                for verb in rule.get("verbs", []):
                    complete &= "*" not in (api_group, resource, verb)
                    for name in rule.get("resourceNames") or [""]:
                        base, _, sub = resource.partition("/")
                        out.append({"namespace": namespace, "group": api_group, "resource": base, "subresource": sub, "verb": verb, "name": name})
    return out, complete
