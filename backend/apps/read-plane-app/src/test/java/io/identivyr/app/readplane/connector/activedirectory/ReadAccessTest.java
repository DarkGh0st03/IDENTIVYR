package io.identivyr.app.readplane.connector.activedirectory;

import static io.identivyr.app.readplane.connector.activedirectory.FakeDirectory.ace;
import static io.identivyr.app.readplane.connector.activedirectory.FakeDirectory.descriptor;
import static org.assertj.core.api.Assertions.assertThat;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/** The proof that an attribute was readable: hand-made descriptors, and what a Samba domain controller really returned. */
class ReadAccessTest {

    static final byte[] MEMBER = FakeDirectory.guidBytes(1);
    static final byte[] MEMBERSHIP_SET = FakeDirectory.guidBytes(2);
    static final byte[] GROUP = FakeDirectory.guidBytes(3);
    static final byte[] OTHER = FakeDirectory.guidBytes(4);
    static final String ME = "S-1-5-21-1-2-3-1100";
    static final String MY_GROUP = "S-1-5-21-1-2-3-1200";
    static final String STRANGER = "S-1-5-21-1-2-3-1300";
    static final int READ = FakeDirectory.READ;
    static final int CONTROL = FakeDirectory.CONTROL;
    static final int LIST = FakeDirectory.LIST;

    final ReadAccess access = access(false);

    static ReadAccess access(boolean confidential) {
        return new ReadAccess(Set.of(ME, MY_GROUP),
                Map.of("member", new ReadAccess.AttributeSchema(AdValues.guid(MEMBER), Optional.of(AdValues.guid(MEMBERSHIP_SET)), confidential)),
                Map.of("group", AdValues.guid(GROUP)));
    }

    boolean reads(byte[]... aces) {
        return access.mayRead(descriptor(null, aces), "member", "group", Optional.empty());
    }

    @Test
    @DisplayName("the first entry that names the right decides; an empty list grants nothing")
    void order() {
        assertThat(reads()).isFalse();
        assertThat(reads(ace(0, 0, READ, null, ME))).isTrue();
        assertThat(reads(ace(0, 0, LIST, null, ME))).isFalse();
        assertThat(reads(ace(0, 0, READ, null, STRANGER))).isFalse();
        assertThat(reads(ace(1, 0, READ, null, STRANGER), ace(0, 0, READ, null, MY_GROUP))).isTrue();
        assertThat(reads(ace(1, 0, READ, null, MY_GROUP), ace(0, 0, READ, null, ME))).isFalse();
        assertThat(reads(ace(0, 0, READ, null, ME), ace(1, 0, READ, null, ME))).isTrue();
        assertThat(reads(ace(1, 0, LIST, null, ME), ace(0, 0, READ, null, ME))).isTrue();
    }

    @Test
    @DisplayName("an object entry counts if it names the attribute, its property set, the class or nothing")
    void objectTypes() {
        for (byte[] type : Arrays.asList(MEMBER, MEMBERSHIP_SET, GROUP, null)) {
            assertThat(reads(ace(5, 0, READ, type, ME))).isTrue();
            assertThat(reads(ace(6, 0, READ, type, ME), ace(0, 0, READ, null, ME))).isFalse();
        }
        assertThat(reads(ace(5, 0, READ, OTHER, ME))).isFalse();
        assertThat(reads(ace(6, 0, READ, OTHER, ME), ace(0, 0, READ, null, ME))).isTrue();
    }

    @Test
    @DisplayName("an inherit-only entry does not apply to the object that carries it")
    void inheritOnly() {
        assertThat(reads(ace(0, 0x8, READ, null, ME))).isFalse();
        assertThat(reads(ace(1, 0x8, READ, null, ME), ace(0, 0x2, READ, null, ME))).isTrue();
        assertThat(reads(ace(0x55, 0x8, READ, null, ME), ace(0, 0, READ, null, ME))).isTrue();
    }

    @Test
    @DisplayName("generic rights include reading; conditional and unknown entries never prove anything")
    void conservative() {
        assertThat(reads(ace(0, 0, 0x80000000, null, ME))).isTrue();
        assertThat(reads(ace(0, 0, 0x10000000, null, ME))).isTrue();
        assertThat(reads(ace(1, 0, 0x80000000, null, ME), ace(0, 0, READ, null, ME))).isFalse();
        for (int allow : new int[] {9, 11}) {
            assertThat(reads(ace(allow, 0, READ, null, ME))).isFalse();
            assertThat(reads(ace(allow, 0, READ, null, ME), ace(0, 0, READ, null, ME))).isTrue();
        }
        for (int deny : new int[] {10, 12}) {
            assertThat(reads(ace(deny, 0, READ, null, ME), ace(0, 0, READ, null, ME))).isFalse();
        }
        assertThat(reads(ace(0x55, 0, READ, null, STRANGER), ace(0, 0, READ, null, ME))).isFalse();
    }

    @Test
    @DisplayName("a confidential attribute also needs CONTROL_ACCESS, from the same or another entry")
    void confidential() {
        ReadAccess strict = access(true);
        assertThat(strict.mayRead(descriptor(null, ace(0, 0, READ, null, ME)), "member", "group", Optional.empty())).isFalse();
        assertThat(strict.mayRead(descriptor(null, ace(0, 0, READ | CONTROL, null, ME)), "member", "group", Optional.empty())).isTrue();
        assertThat(strict.mayRead(descriptor(null, ace(0, 0, READ, null, ME), ace(5, 0, CONTROL, MEMBER, MY_GROUP)), "member", "group",
                Optional.empty())).isTrue();
        assertThat(strict.mayRead(descriptor(null, ace(0, 0, READ, null, ME), ace(1, 0, CONTROL, null, ME), ace(0, 0, CONTROL, null, ME)),
                "member", "group", Optional.empty())).isFalse();
    }

    @Test
    @DisplayName("SELF is the object's own identifier, OWNER RIGHTS the owner (only as a denial)")
    void selfAndOwner() {
        byte[] self = descriptor(null, ace(1, 0, READ, null, "S-1-5-10"), ace(0, 0, READ, null, ME));
        assertThat(access.mayRead(self, "member", "group", Optional.of(MY_GROUP))).isFalse();
        assertThat(access.mayRead(self, "member", "group", Optional.of(STRANGER))).isTrue();
        assertThat(access.mayRead(descriptor(ME, ace(1, 0, READ, null, "S-1-3-4"), ace(0, 0, READ, null, ME)), "member", "group",
                Optional.empty())).isFalse();
        assertThat(access.mayRead(descriptor(STRANGER, ace(1, 0, READ, null, "S-1-3-4"), ace(0, 0, READ, null, ME)), "member", "group",
                Optional.empty())).isTrue();
        assertThat(access.mayRead(descriptor(null, ace(0, 0, READ, null, "S-1-5-10")), "member", "group", Optional.of(MY_GROUP))).isTrue();
        // If the identifier may not be read, the object could be the reader: SELF then counts as a denial, never as a grant.
        assertThat(access.mayRead(self, "member", "group", Optional.empty())).isFalse();
        assertThat(access.mayRead(descriptor(null, ace(0, 0, READ, null, "S-1-5-10")), "member", "group", Optional.empty())).isFalse();
        assertThat(access.mayRead(descriptor(ME, ace(0, 0, READ, null, "S-1-3-4")), "member", "group", Optional.empty())).isFalse();
    }

    @Test
    @DisplayName("listing children is a right of its own")
    void listing() {
        assertThat(access.mayList(descriptor(null, ace(0, 0, READ, null, ME)), "group", Optional.empty())).isFalse();
        assertThat(access.mayList(descriptor(null, ace(0, 0, LIST, null, ME)), "group", Optional.empty())).isTrue();
        assertThat(access.mayList(descriptor(null, ace(0, 0, LIST, null, ME)), "unknown-class", Optional.empty())).isFalse();
    }

    @Test
    @DisplayName("no descriptor, no list, an unknown attribute or class, or malformed bytes prove nothing")
    void unprovable() {
        byte[] good = descriptor(null, ace(0, 0, READ, null, ME));
        assertThat(access.mayRead(good, "member", "group", Optional.empty())).isTrue();
        assertThat(access.mayRead(null, "member", "group", Optional.empty())).isFalse();
        assertThat(access.mayRead(good, "employeeID", "group", Optional.empty())).isFalse();
        assertThat(access.mayRead(good, "member", "unknown-class", Optional.empty())).isFalse();
        byte[] noList = good.clone();
        noList[2] = 0;
        assertThat(access.mayRead(noList, "member", "group", Optional.empty())).isFalse();
        for (int length = 0; length < good.length; length++) {
            assertThat(access.mayRead(Arrays.copyOf(good, length), "member", "group", Optional.empty())).as("%d bytes", length).isFalse();
        }
        byte[] endless = good.clone();
        endless[30] = 0;
        endless[31] = 0;
        assertThat(access.mayRead(endless, "member", "group", Optional.empty())).isFalse();
    }

    @Test
    @DisplayName("on 400 generated descriptors nothing a Samba domain controller withheld is ever taken as readable")
    void sambaOracle() throws Exception {
        ReadAccess samba = null;
        int readable = 0;
        int withheld = 0;
        List<String> falseProofs = new ArrayList<>();
        List<String> unproven = new ArrayList<>();
        try (BufferedReader in = new BufferedReader(new InputStreamReader(
                ReadAccessTest.class.getResourceAsStream("/active-directory/samba-member-read-access.tsv"), StandardCharsets.UTF_8))) {
            for (String line = in.readLine(); line != null; line = in.readLine()) {
                if (line.startsWith("#")) {
                    continue;
                }
                String[] f = line.split("\t");
                if (f[0].equals("token")) {
                    samba = new ReadAccess(Set.of(f[1].split(" ")),
                            Map.of("member", new ReadAccess.AttributeSchema("bf9679c0-0de6-11d0-a285-00aa003049e2",
                                    Optional.of("bc0ac240-79a9-11d0-9020-00c04fc2d4cf"), false)),
                            Map.of("group", "bf967a9c-0de6-11d0-a285-00aa003049e2"));
                    continue;
                }
                boolean returned = Boolean.parseBoolean(f[1]);
                if (returned) {
                    readable++;
                } else {
                    withheld++;
                }
                // The groups are not the reader: any identifier outside its token says so.
                boolean proven = samba.mayRead(Base64.getDecoder().decode(f[2]), "member", "group", Optional.of("S-1-5-21-1-2-3-4"));
                if (proven && !returned) {
                    falseProofs.add(f[0]);
                } else if (!proven && returned) {
                    unproven.add(f[0]);
                }
            }
        }
        assertThat(readable).isEqualTo(169);
        assertThat(withheld).isEqualTo(231);
        assertThat(falseProofs).isEmpty();
        // Samba also returns an attribute on which only CONTROL_ACCESS was granted; MS-ADTS does not. The stricter reading stays.
        assertThat(unproven).containsExactlyInAnyOrder("rnd-023", "rnd-030", "rnd-169", "rnd-189", "rnd-232", "rnd-269", "rnd-275",
                "rnd-313", "rnd-343", "rnd-367", "rnd-384");
    }
}
