"""Deliberate faults in the detection of denied reads and the matching of names of the Active Directory connector (ADR-040 §4), for mutate.py.

  JAVA_HOME=JDK25 python3 tools/mutation/mutate.py . tools/mutation/ad_denied_reads.py 3 -o -pl apps/read-plane-app -am test -DargLine=-Xmx1g \
      -Dsurefire.skipAfterFailureCount=1 -Dtest='ReadAccessTest,ActiveDirectoryConnectorTest'
"""
D = 'apps/read-plane-app/src/main/java/io/identivyr/app/readplane/connector/activedirectory/'
C, R = D + 'ActiveDirectoryConnector.java', D + 'ReadAccess.java'

FOUND = 'Scanned s = byDn.get(dn);'


def nearly(more):
    """A member is also the scanned object whose name is equal after folding."""
    return ('Scanned s = byDn.get(byDn.containsKey(dn) ? dn : byDn.keySet().stream().filter(k -> normalize(k)' + more + '.equals(normalize(dn)' + more
            + ')).findFirst().orElse(dn));')


M = [(n, f, a, b, 'killed') for n, f, a, b in [
    ('space-is-not-part-of-a-name', C, FOUND, nearly('.replace(", ", ",")')),
    ('case-is-not-part-of-a-name', C, FOUND, nearly('')),
    ('unknown-name-not-asked-for', C, '            return lookup(dn, source);\n', '            return Optional.empty();\n'),
    # Members that are no objects of the source (connector 0.3.0).
    ('foreign-principal-rejected', C, 'classes.contains("foreignsecurityprincipal") ? FOREIGN_PRINCIPAL\n                        : ', ''),
    ('contact-rejected', C, 'classes.contains("contact") ? CONTACT : null', 'null'),
    ('foreign-principal-is-a-contact', C, '? FOREIGN_PRINCIPAL\n', '? CONTACT\n'),
    ('every-other-class-is-a-contact', C, 'classes.contains("contact") ? CONTACT : null', 'CONTACT'),
    ('unread-class-is-unsupported', C, 'if (type == null && guid.isPresent() && !classes.isEmpty()) {', 'if (type == null && guid.isPresent()) {'),
    ('unsupported-class-is-unread', C, '                    unsupported.add(name);\n', ''),
    ('spent-lookups-are-unread', C, 'resolved.containsKey(name) ? "active-directory.unreadable.member" : "active-directory.lookup-limit"', '"active-directory.unreadable.member"'),
    # One entry does not stop a discovery.
    ('a-group-in-itself-is-a-membership', C, 'if (from.get().equals(to)) {', 'if (false) {'),
    ('a-group-in-itself-is-not-said', C, '                plan.problem(Problem.at(ErrorClass.INVALID_SOURCE_DATA, "active-directory.member-of-itself", locator(to.nativeId().value())));\n', ''),
    ('a-group-in-itself-spoils-the-list', C, 'plan.problem(Problem.at(ErrorClass.INVALID_SOURCE_DATA, "active-directory.member-of-itself", ', 'plan.reject(p, MEMBER_OF, Problem.at(ErrorClass.INVALID_SOURCE_DATA, "active-directory.member-of-itself", '),
    ('a-group-in-itself-ends-the-list', C, '"active-directory.member-of-itself", locator(to.nativeId().value())));\n                continue;', '"active-directory.member-of-itself", locator(to.nativeId().value())));\n                break;'),
    ('a-refused-member-stops-all', C, 'if (e.errorClass() == ErrorClass.INVALID_SOURCE_DATA || e.errorClass() == ErrorClass.AUTHORIZATION) {', 'if (false) {'),
    ('a-member-of-another-domain-stops-all', C, 'e.errorClass() == ErrorClass.INVALID_SOURCE_DATA || e.errorClass() == ErrorClass.AUTHORIZATION', 'e.errorClass() == ErrorClass.AUTHORIZATION'),
    ('a-denied-member-stops-all', C, 'e.errorClass() == ErrorClass.INVALID_SOURCE_DATA || e.errorClass() == ErrorClass.AUTHORIZATION', 'e.errorClass() == ErrorClass.INVALID_SOURCE_DATA'),
    ('a-server-that-fails-is-a-missing-member', C, 'if (e.errorClass() == ErrorClass.INVALID_SOURCE_DATA || e.errorClass() == ErrorClass.AUTHORIZATION) {', 'if (true) {'),
    ('empty-list-taken-as-read', C, 'if (memberKey(read).isEmpty() && !unread.mayRead(read, "member")) {', 'if (false) {'),
    ('every-empty-list-unread', C, 'if (memberKey(read).isEmpty() && !unread.mayRead(read, "member")) {', 'if (memberKey(read).isEmpty()) {'),
    ('returned-list-needs-proof', C, 'if (memberKey(read).isEmpty() && !unread.mayRead(read, "member")) {', 'if (!unread.mayRead(read, "member")) {'),
    ('lost-range-taken-as-end', C, 'if (current == group) {', 'if (current != null) {'),
    ('missing-primary-group-ignored', C, '        if (rid.isEmpty()) {\n            plan.reject(p, PRIMARY_GROUP, Problem.at(ErrorClass.AUTHORIZATION, "active-directory.unreadable.primary-group",\n                    locator(from.nativeId().value())));\n',
     '        if (rid.isEmpty()) {\n'),
    ('missing-mandatory-ignored', C, '                if (e.values(a).isEmpty()) {\n                    attribute(p, type, a);', '                if (false) {\n                    attribute(p, type, a);'),
    ('missing-optional-ignored', C, 'if (e.values(a).isEmpty() && !mayRead(e, a)) {', 'if (false) {'),
    ('every-missing-optional-unread', C, 'if (e.values(a).isEmpty() && !mayRead(e, a)) {', 'if (e.values(a).isEmpty()) {'),
    ('unread-attribute-keeps-coverage', C, '            plan.partial(p, type);\n            count(p, CODES.get(name));', '            count(p, CODES.get(name));'),
    ('unread-service-name-is-false', C, 'if (!e.values("servicePrincipalName").isEmpty() || unread.mayRead(e, "servicePrincipalName")) {', 'if (true) {'),
    ('hidden-class-ignored', C, '                all(p, "object");', '                p.value();'),
    ('hidden-children-ignored', C, '                all(p, "children");', '                p.value();'),
    ('only-units-checked-for-children', C, 'type(classes).filter(t -> !t.equals(ORGANIZATIONAL_UNIT)).isEmpty()', 'type(classes).filter(ORGANIZATIONAL_UNIT::equals).isPresent()'),
    ('hidden-objects-spare-memberships', C, 'SUBTREE_TYPES.forEach(t -> plan.partial(p, t));\n            count(', 'SUBTREE_TYPES.subList(0, 4).forEach(t -> plan.partial(p, t));\n            count('),
    ('problems-not-reported', C, '            unread.report();\n', ''),
    ('unavailable-schema-tolerated', C, 'if (e.errorClass() != ErrorClass.AUTHORIZATION && e.errorClass() != ErrorClass.CONFIGURATION) {', 'if (false) {'),
    ('no-descriptor-is-proof', R, '        if (descriptor == null) {\n            return false;', '        if (descriptor == null) {\n            return true;'),
    ('no-list-is-proof', R, '                // Documented as "everything granted", but also what a server that withholds the list would send.\n                return false;', '                return true;'),
    ('end-of-list-is-proof', R, '                at += size;\n            }\n            return false;', '                at += size;\n            }\n            return true;'),
    ('malformed-is-proof', R, 'IllegalArgumentException malformed) {\n            return false;', 'IllegalArgumentException malformed) {\n            return true;'),
    ('denials-ignored', R, 'if (deny && (mask & remaining) != 0) {', 'if (false) {'),
    ('denial-of-another-right-counts', R, 'if (deny && (mask & remaining) != 0) {', 'if (deny) {'),
    ('one-of-two-rights-is-enough', R, 'if (remaining == 0) {', 'if (remaining != wanted) {'),
    ('inherit-only-applies', R, 'if ((flags & INHERIT_ONLY) == 0) {', 'if (true) {'),
    ('unknown-entries-skipped', R, 'if (!allow && !conditionalAllow && !deny) {', 'if (false) {'),
    ('conditional-allow-is-proof', R, 'boolean allow = type == 0 || type == 5;', 'boolean allow = type == 0 || type == 5 || type == 9 || type == 11;'),
    ('conditional-denial-ignored', R, 'type == 9 || type == 11;\n                boolean deny = type == 1 || type == 6 || type == 10 || type == 12;',
     'type >= 9 && type <= 12;\n                boolean deny = type == 1 || type == 6;'),
    ('object-type-ignored', R, 'concerns = node.contains(', 'concerns = true || node.contains('),
    ('property-set-ignored', R, '        schema.propertySet().ifPresent(node::add);\n', ''),
    ('confidential-ignored', R, '(schema.confidential() ? CONTROL_ACCESS : 0)', '0'),
    ('generic-rights-ignored', R, 'int mask = rights(b.getInt(at + 4));', 'int mask = b.getInt(at + 4);'),
    ('self-ignored', R, '                allowed.add(PRINCIPAL_SELF);\n', '                allowed.size();\n'),
    ('owner-denial-ignored', R, '                denied.add(OWNER_RIGHTS);\n', '                denied.size();\n'),
    ('owner-allowance-believed', R, '                denied.add(OWNER_RIGHTS);\n', '                denied.add(OWNER_RIGHTS);\n                allowed.add(OWNER_RIGHTS);\n'),
    ('listing-by-reading', R, 'granted(descriptor, LIST_CONTENTS,', 'granted(descriptor, READ_PROPERTY,'),
    ('self-with-a-hidden-sid-is-somebody-else', R, '                denied.add(PRINCIPAL_SELF);\n', ''),
    ('hidden-sid-is-granted-as-self', R, 'if (objectSid.filter(token::contains).isPresent()) {', 'if (objectSid.isEmpty() || objectSid.filter(token::contains).isPresent()) {'),
]]
