package io.identivyr.governance;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.SortedSet;
import java.util.TreeSet;

/** The optional part {@code resources} (FR-010), read as strictly as the rest. */
final class ResourceDecoder {

    static final String RESOURCES = "resources";
    private static final Set<String> CITED = Set.of("Secret", "ConfigMap", "PersistentVolumeClaim", "PersistentVolumeClaimTemplate");
    private static final Set<String> CLASSES = Set.of(DeclaredResource.CRITICAL, DeclaredResource.PERSONAL_DATA, DeclaredResource.ORDINARY);

    private ResourceDecoder() {
    }

    static List<String> given(Object tree) {
        return tree instanceof Map<?, ?> m && m.containsKey(RESOURCES) ? List.of(RESOURCES) : List.of();
    }

    static List<DeclaredResource> decode(Map<String, Object> root, Set<String> clusters, Set<String> servers) {
        List<DeclaredResource> out = new ArrayList<>();
        if (!root.containsKey(RESOURCES)) {
            return out;
        }
        Set<List<Object>> seen = new HashSet<>();
        DeclarationDecoder.each(root, RESOURCES, (item, at) -> {
            String type = item instanceof Map<?, ?> m && m.get("type") instanceof String t ? t : "";
            // The keys say where the name is unique: two namespaces can have a secret of the same name.
            List<String> places = CITED.contains(type) ? List.of("namespace") : "pg.schema".equals(type) ? List.of("database")
                    : "pg.relation".equals(type) ? List.of("database", "schema") : List.of();
            List<String> keys = new ArrayList<>(List.of("source", "type", "name", "classes"));
            keys.addAll(places);
            Map<String, Object> o = DeclarationDecoder.object(item, at, keys.toArray(String[]::new));
            String source = DeclarationDecoder.text(o, "source", at);
            DeclarationDecoder.text(o, "type", at);
            boolean cluster = clusters.contains(source) && (CITED.contains(type) || type.equals("k8s.namespace"));
            boolean server = servers.contains(source) && Set.of("pg.database", "pg.schema", "pg.relation").contains(type);
            if (!cluster && !server) {
                throw DeclarationDecoder.invalid("outside-perimeter", at);
            }
            List<String> place = places.stream().map(p -> DeclarationDecoder.text(o, p, at)).toList();
            String name = DeclarationDecoder.text(o, "name", at);
            SortedSet<String> classes = new TreeSet<>();
            DeclarationDecoder.each(o, "classes", at, (c, where) -> {
                String value = DeclarationDecoder.text(c, where);
                if (!CLASSES.contains(value)) {
                    throw DeclarationDecoder.invalid("unknown-value", where);
                }
                DeclarationDecoder.once(classes.add(value) ? null : value, where);
            });
            if (classes.isEmpty()) {
                throw DeclarationDecoder.invalid("no-class", at + ".classes");
            }
            if (classes.contains(DeclaredResource.ORDINARY) && classes.size() > 1) {
                throw DeclarationDecoder.invalid("ordinary-with-another-class", at + ".classes");
            }
            DeclarationDecoder.once(seen.add(List.of(source, type, place, name)) ? null : name, at);
            out.add(new DeclaredResource(source, type, place, name, Collections.unmodifiableSortedSet(classes)));
        });
        return out;
    }
}
