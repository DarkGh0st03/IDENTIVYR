package io.identivyr.access.kubernetes;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalStateException;

import io.identivyr.access.AccessResult.Outcome;
import io.identivyr.access.ItemTypes;
import io.identivyr.access.kubernetes.GoldenCases.Binding;
import io.identivyr.access.kubernetes.GoldenCases.Rbac;
import io.identivyr.access.kubernetes.GoldenCases.Role;
import io.identivyr.access.kubernetes.GoldenCases.Rule;
import io.identivyr.observation.projection.Projection.SourceState;
import java.lang.reflect.Modifier;
import java.util.Arrays;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/** What a question about a cluster loads: the types that {@link KubernetesFacts} looks at, and no fewer. */
class KubernetesReadsTest {

    @Test
    @DisplayName("Every type that the facts name is loaded, and nothing else")
    void everyTypeIsLoaded() throws IllegalAccessException {
        Set<String> named = new TreeSet<>();
        for (var f : Arrays.stream(KubernetesFacts.class.getDeclaredFields()).filter(f -> Modifier.isStatic(f.getModifiers()) && f.getType() == String.class).toList()) {
            f.setAccessible(true);
            String value = (String) Objects.requireNonNull(f.get(null));
            if (value.startsWith("k8s.")) {
                named.add(value);
            }
        }
        Set<String> loaded = new TreeSet<>(KubernetesFacts.READS.objects());
        loaded.addAll(KubernetesFacts.READS.relationships());
        assertThat(loaded).isEqualTo(named).hasSize(9);
        assertThat(KubernetesFacts.BY_PAGE.types()).isEqualTo(KubernetesFacts.READS);
    }

    @Test
    @DisplayName("Types cover others only with both their objects and their relationships")
    void covers() {
        ItemTypes types = ItemTypes.of(Set.of("a", "b"), Set.of("x"));
        assertThat(types.covers(ItemTypes.of(Set.of("a"), Set.of("x")))).isTrue();
        assertThat(types.covers(ItemTypes.of(Set.of("a"), Set.of("y")))).isFalse();
        assertThat(types.covers(ItemTypes.of(Set.of("c"), Set.of("x")))).isFalse();
    }

    @Test
    @DisplayName("What was read is joined once: a second time it would be an empty cluster")
    void joinedOnce() {
        RbacWorld world = new RbacWorld(new Rbac(List.of(), List.of(), List.of()), "a");
        KubernetesFacts.Reader reader = new KubernetesFacts.Reader();
        SourceState source = RbacWorld.source(io.identivyr.observation.projection.Projection.IdentityConfidence.CONFIRMED);
        reader.join(source, world.coverage.values());
        assertThatIllegalStateException().isThrownBy(() -> reader.join(source, world.coverage.values()));
    }

    @Test
    @DisplayName("A binding of several users and accounts gives its role to each of them, whatever their order")
    void everySubjectOfABinding() {
        Role role = new Role("Role", "a", "r");
        List<Binding> bindings = List.of(new Binding("RoleBinding", "a", "b", "Role", "r", "ServiceAccount", "a", "one"),
                new Binding("RoleBinding", "a", "b", "Role", "r", "ServiceAccount", "b", "two"),
                new Binding("RoleBinding", "a", "b", "Role", "r", "User", null, "ann"),
                new Binding("RoleBinding", "a", "b", "Role", "r", "User", null, "bob"));
        RbacWorld world = new RbacWorld(new Rbac(List.of(role), List.of(new Rule(role, Set.of("get"), Set.of("core"), Set.of("secrets"), Set.of(), Set.of())), bindings), "a", "b")
                .account("a", "one").account("b", "two").account("a", "two");
        KubernetesRequest secret = KubernetesRequest.resource("get", "", "secrets", null, "a", "n");
        for (String user : List.of("system:serviceaccount:a:one", "system:serviceaccount:b:two", "ann", "bob")) {
            assertThat(world.ask(user, Optional.empty(), secret).outcome()).as(user).isEqualTo(Outcome.CONFIRMED);
        }
        assertThat(world.ask("system:serviceaccount:a:two", Optional.empty(), secret).outcome()).isEqualTo(Outcome.DENIED);
    }
}
