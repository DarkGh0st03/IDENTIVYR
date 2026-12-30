package io.identivyr.app.core.idp;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.identivyr.app.core.idp.IdpEvent.Kind;
import io.identivyr.app.core.idp.IdpEvent.UnreadableException;
import io.identivyr.evidence.LedgerEventDraft;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ObjectNode;

/** What is kept of an event, and what is not, also for events that nobody has seen yet. */
class IdpEventTest {

    private static final String A = "11111111-1111-4111-8111-111111111111";
    private static final String B = "22222222-2222-4222-8222-222222222222";
    private static final String C = "33333333-3333-4333-8333-333333333333";
    private static final UUID COLLECTION = UUID.fromString(C);

    private static ObjectNode admin(String resource, String path, String representation) {
        ObjectNode event = (ObjectNode) JsonMapper.shared().readTree("{\"id\":\"" + A + "\",\"time\":1798360615962,\"realmId\":\"" + C
                + "\",\"operationType\":\"UPDATE\",\"authDetails\":{\"realmId\":\"" + C + "\",\"userId\":\"" + B
                + "\",\"clientId\":\"" + A + "\",\"ipAddress\":\"192.0.2.77\"}}");
        event.put("resourceType", resource);
        if (path != null) {
            event.put("resourcePath", path);
        }
        if (representation != null) {
            event.put("representation", representation);
        }
        return event;
    }

    private static LedgerEventDraft draft(ObjectNode event) throws UnreadableException {
        return IdpEvent.of(Kind.ADMIN, event, COLLECTION).draft();
    }

    @Test
    @DisplayName("SR-028: what is not known by name becomes a fixed word or is dropped; nothing of it is kept")
    void nothingUnknown() throws Exception {
        ObjectNode event = admin("CLIENT_ROLE_MAPPING", "users/" + B + "/role-mappings/clients/" + A,
                "[{\"name\":\"zqrole\"},{\"name\":\"platform-admin\"},{}]");
        event.set("details", JsonMapper.shared().readTree("{\"credential_type\":\"zqtype\",\"updated_enabled\":\"zq\",\"username\":\"zqname\"}"));
        event.put("error", "zqerror");
        LedgerEventDraft draft = draft(event);
        assertThat(draft.payload().entries()).containsEntry("roles", List.of("other", "platform-admin")).containsEntry("factor", "other")
                .containsEntry("client", A).containsEntry("actorRealm", "same");
        assertThat(draft.outcome().name()).isEqualTo("FAILURE");
        assertThat(draft.toString() + draft.payloadJson()).doesNotContain("zq", "192.0.2.77");

        LedgerEventDraft strange = draft(admin("ZQ_NEW", "zq/" + B + "/zq", "{\"zq\":\"zq\"}"));
        assertThat(strange.target().id()).isEqualTo("admin");
        assertThat(strange.toString() + strange.payloadJson()).doesNotContain("zq");
    }

    @ParameterizedTest
    @CsvSource(delimiter = '|', nullValues = "-", value = {"users/" + B + "|idp_user|" + B, "users/" + B + "/reset-password|idp_user|" + B,
        "clients/" + A + "|idp_client|" + A, "clients/" + A + "/client-secret|idp_client|" + A, "users/zq|idp_realm|admin",
        "x/users/" + B + "|idp_realm|admin",
        "groups/" + B + "/role-mappings/clients/" + A + "|idp_group|" + B, "groups/" + B + "|idp_group|" + B, "default-groups/" + B + "|idp_group|" + B,
        "users/" + A + "/groups/" + B + "|idp_user|" + A, "-|idp_realm|admin"})
    @DisplayName("The target is the person or the client of the path, when it is one")
    void target(String path, String type, String id) throws Exception {
        assertThat(draft(admin("USER", path, null)).target()).isEqualTo(new io.identivyr.evidence.Target(type, id));
    }

    @Test
    @DisplayName("Roles that the realm does not record are not observed, and are not none")
    void rolesNotRecorded() throws Exception {
        for (String representation : java.util.Arrays.asList(null, "not json", "[]", "{}")) {
            assertThat(draft(admin("REALM_ROLE_MAPPING", "users/" + B + "/role-mappings/realm", representation)).payload().entries())
                    .as(representation).containsEntry("roles", List.of("not-observed"));
        }
    }

    @ParameterizedTest
    @CsvSource(delimiter = '|', value = {"roles-by-id/" + B + "/composites|" + B, "clients/" + A + "/roles/platform-viewer/composites|platform-viewer",
        "clients/" + A + "/roles/zqrole/composites|other", "roles/zqrole/composites|other", "roles/default-roles-identivyr-admin/composites|default-roles"})
    @DisplayName("SR-006: a role put inside another says which roles, and into which, as far as their names are known")
    void roleInsideAnother(String path, String into) throws Exception {
        LedgerEventDraft draft = draft(admin("CLIENT_ROLE", path, "[{\"name\":\"platform-admin\"},{\"name\":\"zqrole\"}]"));
        assertThat(draft.payload().entries()).containsEntry("roles", List.of("other", "platform-admin")).containsEntry("into", into);
        assertThat(draft.toString() + draft.payloadJson()).doesNotContain("zq");
        assertThat(draft(admin("CLIENT_ROLE", path, null)).payload().entries()).containsEntry("roles", List.of("not-observed"));
    }

    @Test
    @DisplayName("SR-006: a role given to a group, and somebody who joins it, name the same group")
    void groups() throws Exception {
        assertThat(draft(admin("CLIENT_ROLE_MAPPING", "groups/" + B + "/role-mappings/clients/" + A, "[{\"name\":\"platform-admin\"}]")).payload().entries())
                .containsEntry("client", A).containsEntry("roles", List.of("platform-admin")).doesNotContainKeys("group", "into");
        assertThat(draft(admin("GROUP_MEMBERSHIP", "users/" + A + "/groups/" + B, "{\"name\":\"zq\"}")).payload().entries()).containsEntry("group", B);
    }

    @Test
    @DisplayName("An action on the realm changes no setting, and has no details to miss")
    void actionOnTheRealm() throws Exception {
        ObjectNode event = admin("REALM", "logout-all", null).put("operationType", "ACTION");
        assertThat(IdpEvent.of(Kind.ADMIN, event, COLLECTION).stopped()).isFalse();
    }

    @ParameterizedTest
    @CsvSource(delimiter = '|', nullValues = "-", value = {
        "REALM|events/config|{\"adminEventsEnabled\":false,\"eventsEnabled\":true}|true", "REALM|-|{\"adminEventsEnabled\":false}|true",
        "REALM|events/config|{\"adminEventsEnabled\":true,\"eventsEnabled\":false}|true",
        "REALM|events/config|{\"adminEventsEnabled\":true,\"eventsEnabled\":true,\"enabledEventTypes\":[\"LOGIN\"]}|true",
        "REALM|events/config|{\"adminEventsEnabled\":true,\"eventsEnabled\":true,\"enabledEventTypes\":[]}|false",
        "REALM|events/config|-|true", "REALM|-|-|true", "REALM|-|{\"adminEventsDetailsEnabled\":false}|true", "REALM|-|{\"displayName\":\"x\"}|false",
        "USER|users/x|{\"adminEventsEnabled\":false}|false"})
    @DisplayName("A change that stops the recording, or does not say what it did to it, is one; any other is not")
    void stopped(String resource, String path, String representation, boolean stopped) throws Exception {
        IdpEvent event = IdpEvent.of(Kind.ADMIN, admin(resource, path, representation), COLLECTION);
        assertThat(event.stopped()).isEqualTo(stopped);
        assertThat(event.draft().payload().entries().containsKey("recording")).isEqualTo(stopped);
    }

    @ParameterizedTest
    @ValueSource(strings = {"{\"id\":\"zq\"}", "{\"time\":\"5\"}", "{\"time\":1.5}", "{\"time\":5}", "{\"operationType\":\"ZQ\"}", "{\"resourceType\":\"zq zq\"}",
        "{\"resourceType\":null}"})
    @DisplayName("An event that cannot be understood is not kept in part, and nothing of it is in the message")
    void unreadable(String change) {
        ObjectNode event = admin("USER", null, null);
        event.setAll((ObjectNode) JsonMapper.shared().readTree(change));
        assertThatThrownBy(() -> draft(event)).isInstanceOf(UnreadableException.class).message().doesNotContain("zq");
    }

    @Test
    @DisplayName("An event without an author is not given to a person; one of a master administrator is told from one of the realm")
    void authors() throws Exception {
        ObjectNode event = admin("USER", null, null);
        event.set("authDetails", JsonMapper.shared().readTree("{\"realmId\":\"" + A + "\"}"));
        assertThat(draft(event).actor()).isEqualTo(io.identivyr.evidence.Actor.system("keycloak"));
        assertThat(draft(event).payload().entries()).containsEntry("actorRealm", "other");
        event.remove("authDetails");
        assertThat(draft(event).payload().entries()).containsEntry("actorRealm", "not-observed");
        ObjectNode user = (ObjectNode) JsonMapper.shared().readTree("{\"id\":\"" + A + "\",\"time\":1798360615962,\"type\":\"LOGIN\"}");
        assertThatThrownBy(() -> IdpEvent.of(Kind.USER, user, COLLECTION)).isInstanceOf(UnreadableException.class);
        assertThat(IdpEvent.of(Kind.USER, user.put("type", "REMOVE_TOTP"), COLLECTION).draft().actor())
                .isEqualTo(io.identivyr.evidence.Actor.system("keycloak"));
        assertThat(IdpEvent.ledgerId(Kind.USER, A)).isNotEqualTo(IdpEvent.ledgerId(Kind.ADMIN, A));
    }
}
