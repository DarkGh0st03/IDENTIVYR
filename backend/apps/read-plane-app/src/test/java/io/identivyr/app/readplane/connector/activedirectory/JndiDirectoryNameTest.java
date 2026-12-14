package io.identivyr.app.readplane.connector.activedirectory;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import javax.naming.CompositeName;
import javax.naming.ldap.LdapName;
import org.junit.jupiter.api.Test;

/**
 * Names passed to the directory (found in the M1.3b lab): the extended form {@code <SID=...>}, used to
 * resolve a primary group, is not DN syntax and must reach the server unparsed, as one component; every
 * other name is parsed as a DN.
 */
class JndiDirectoryNameTest {

    @Test
    void anExtendedSidNameIsPassedUnparsed() throws Exception {
        var name = JndiDirectory.name("<SID=S-1-5-21-1310223408-1608695918-2157154223-513>");
        assertThat(name).isInstanceOf(CompositeName.class);
        assertThat(name.size()).isEqualTo(1);
        assertThat(name.get(0)).isEqualTo("<SID=S-1-5-21-1310223408-1608695918-2157154223-513>");
    }

    @Test
    void anyOtherNameIsADistinguishedName() throws Exception {
        assertThat(JndiDirectory.name("CN=grp-all-staff,OU=Groups,DC=lab,DC=identivyr,DC=test")).isInstanceOf(LdapName.class);
        assertThatThrownBy(() -> JndiDirectory.name("<SID=S-1-5-21-1-2-3-513>,DC=lab")).isInstanceOf(javax.naming.InvalidNameException.class);
        assertThatThrownBy(() -> JndiDirectory.name("<GUID=00000000-0000-0000-0000-000000000000>"))
                .isInstanceOf(javax.naming.InvalidNameException.class);
    }
}
