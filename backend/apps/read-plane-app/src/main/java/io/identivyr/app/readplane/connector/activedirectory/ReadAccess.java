package io.identivyr.app.readplane.connector.activedirectory;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Arrays;
import java.util.HashSet;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

/**
 * Whether the discovery identity was allowed to read an attribute, or to list the children, of an object;
 * no I/O.
 *
 * <p>A domain controller answers a read of a denied attribute, and a search filter that names it, exactly
 * as if the attribute did not exist (MS-ADTS 3.1.1.4.3). An attribute that is not returned is therefore
 * empty only if the object's own security descriptor shows that the identity may read it. The descriptor is
 * evaluated as MS-ADTS 5.1.3.3.3 describes, with the security identifiers of the connection's token.
 *
 * <p>The answer is a proof, not a guess: whatever cannot be evaluated (no descriptor, an attribute or class
 * missing from the schema that was read, a conditional or unknown entry) is "not proven". A conditional
 * allow entry is ignored and a conditional deny entry is taken as a denial.
 */
final class ReadAccess {

    /** An attribute's schema: its GUID, its property set, and whether reading it also needs CONTROL_ACCESS. */
    record AttributeSchema(String guid, Optional<String> propertySet, boolean confidential) {
    }

    private static final int LIST_CONTENTS = 0x4;
    private static final int READ_PROPERTY = 0x10;
    private static final int CONTROL_ACCESS = 0x100;
    private static final int GENERIC_READ = 0x80000000;
    private static final int GENERIC_ALL = 0x10000000;
    /** What the generic rights mean on a directory object (MS-ADTS 5.1.3.2). */
    private static final int GENERIC_READ_RIGHTS = 0x20094;
    private static final int GENERIC_ALL_RIGHTS = 0xf01ff;

    private static final int DACL_PRESENT = 0x4;
    private static final int INHERIT_ONLY = 0x8;
    private static final int OBJECT_TYPE_PRESENT = 0x1;
    private static final int INHERITED_OBJECT_TYPE_PRESENT = 0x2;
    private static final String PRINCIPAL_SELF = "S-1-5-10";
    private static final String OWNER_RIGHTS = "S-1-3-4";

    private final Set<String> token;
    private final Map<String, AttributeSchema> attributes;
    private final Map<String, String> classes;

    /**
     * @param token the security identifiers of the connection (the root DSE's {@code tokenGroups})
     * @param attributes attribute schemas by lower-case attribute name
     * @param classes schema GUIDs by lower-case class name
     */
    ReadAccess(Set<String> token, Map<String, AttributeSchema> attributes, Map<String, String> classes) {
        this.token = Set.copyOf(token);
        this.attributes = Map.copyOf(attributes);
        this.classes = Map.copyOf(classes);
    }

    /** Whether the identity is proven to be allowed to read {@code attribute} of an object. */
    boolean mayRead(byte[] descriptor, String attribute, String objectClass, Optional<String> objectSid) {
        AttributeSchema schema = attributes.get(attribute.toLowerCase(Locale.ROOT));
        String classGuid = classes.get(objectClass);
        if (schema == null || classGuid == null) {
            return false;
        }
        Set<String> node = new HashSet<>(Set.of(schema.guid(), classGuid));
        schema.propertySet().ifPresent(node::add);
        return granted(descriptor, READ_PROPERTY | (schema.confidential() ? CONTROL_ACCESS : 0), node, objectSid);
    }

    /** Whether the identity is proven to see the children of an object: without this right they are invisible. */
    boolean mayList(byte[] descriptor, String objectClass, Optional<String> objectSid) {
        String classGuid = classes.get(objectClass);
        return classGuid != null && granted(descriptor, LIST_CONTENTS, Set.of(classGuid), objectSid);
    }

    /**
     * Walks the discretionary list in order: for each wanted right the first entry that names it decides.
     *
     * @param node the GUIDs an object entry may name to concern what is asked: the attribute, its property set, the class
     */
    private boolean granted(byte[] descriptor, int wanted, Set<String> node, Optional<String> objectSid) {
        if (descriptor == null) {
            return false;
        }
        try {
            ByteBuffer b = ByteBuffer.wrap(descriptor).order(ByteOrder.LITTLE_ENDIAN);
            int dacl = b.getInt(16);
            if ((b.getShort(2) & DACL_PRESENT) == 0 || dacl == 0) {
                // Documented as "everything granted", but also what a server that withholds the list would send.
                return false;
            }
            Set<String> allowed = new HashSet<>(token);
            if (objectSid.filter(token::contains).isPresent()) {
                allowed.add(PRINCIPAL_SELF);
            }
            Set<String> denied = new HashSet<>(allowed);
            if (objectSid.isEmpty()) {
                // Perhaps the object is the reader itself, and who it is may not be read either.
                denied.add(PRINCIPAL_SELF);
            }
            int owner = b.getInt(4);
            if (owner != 0 && token.contains(sid(descriptor, owner))) {
                // Only as a denial: Samba does not honour what OWNER RIGHTS allows on an attribute.
                denied.add(OWNER_RIGHTS);
            }
            int remaining = wanted;
            int at = dacl + 8;
            for (int n = b.getShort(dacl + 4) & 0xffff; n > 0; n--) {
                int type = b.get(at) & 0xff;
                int flags = b.get(at + 1) & 0xff;
                int size = b.getShort(at + 2) & 0xffff;
                if (size < 16) {
                    return false;
                }
                int mask = rights(b.getInt(at + 4));
                boolean object = type == 5 || type == 6 || type == 11 || type == 12;
                boolean allow = type == 0 || type == 5;
                boolean conditionalAllow = type == 9 || type == 11;
                boolean deny = type == 1 || type == 6 || type == 10 || type == 12;
                if ((flags & INHERIT_ONLY) == 0) {
                    if (!allow && !conditionalAllow && !deny) {
                        return false;
                    }
                    int sidAt = at + 8;
                    boolean concerns = true;
                    if (object) {
                        int present = b.getInt(at + 8);
                        sidAt = at + 12;
                        if ((present & OBJECT_TYPE_PRESENT) != 0) {
                            concerns = node.contains(AdValues.guid(slice(descriptor, sidAt, 16)));
                            sidAt += 16;
                        }
                        if ((present & INHERITED_OBJECT_TYPE_PRESENT) != 0) {
                            sidAt += 16;
                        }
                    }
                    if (concerns && (deny ? denied : allowed).contains(sid(descriptor, sidAt))) {
                        if (deny && (mask & remaining) != 0) {
                            return false;
                        }
                        if (allow) {
                            remaining &= ~mask;
                        }
                        if (remaining == 0) {
                            return true;
                        }
                    }
                }
                at += size;
            }
            return false;
        } catch (IndexOutOfBoundsException | IllegalArgumentException malformed) {
            return false;
        }
    }

    private static int rights(int mask) {
        return mask | ((mask & GENERIC_READ) != 0 ? GENERIC_READ_RIGHTS : 0) | ((mask & GENERIC_ALL) != 0 ? GENERIC_ALL_RIGHTS : 0);
    }

    private static String sid(byte[] b, int at) {
        return AdValues.sid(slice(b, at, 8 + 4 * (b[at + 1] & 0xff)));
    }

    /** Never padded: a truncated descriptor is malformed. */
    private static byte[] slice(byte[] b, int from, int length) {
        return Arrays.copyOfRange(b, from, Objects.checkFromIndexSize(from, length, b.length) + length);
    }
}
