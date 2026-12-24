package io.identivyr.access.postgresql;

import io.identivyr.access.postgresql.PostgresqlRequest.Target;
import io.identivyr.observation.projection.Projection.EntryResult;
import io.identivyr.observation.projection.ProjectionEvidence.EntryKey;
import io.identivyr.observation.projection.ProjectionEvidence.Kind;
import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

/**
 * The 57 golden cases of M2-6 about single privileges (V2), the 23 of M2-7 about rows (V3) and what the real connector
 * observed of their cluster. Test data only, written by {@code infra/postgresql-lab/privileges} from a disposable server and
 * never edited by hand.
 */
final class GoldenCases {

    record Case(String id, String topic, String role, PostgresqlRequest request, boolean allowed, String what) {
        @Override
        public String toString() {
            return id + " " + what;
        }
    }

    private GoldenCases() {
    }

    static List<Case> all() {
        return rows("golden-cases.tsv").stream().map(f -> new Case(f[0], f[1], f[2], new PostgresqlRequest(Target.valueOf(f[3]), f[4],
                f[5].equals("null") ? null : f[5], f[6], Integer.parseInt(f[7]), f[8]), Boolean.parseBoolean(f[9]), f[10])).toList();
    }

    static PgWorld world() {
        PgWorld w = PgWorld.empty();
        for (String[] f : rows("golden-observations.tsv")) {
            switch (f[0]) {
                case "object" -> {
                    Map<String, String> facts = new TreeMap<>();
                    for (int i = 4; i < f.length; i++) {
                        facts.put(f[i].substring(0, f[i].indexOf('=')), f[i].substring(f[i].indexOf('=') + 1));
                    }
                    w.put(f[2], f[3], f[1], facts);
                }
                case "relationship" -> w.link(f[2], f[3], f[4], f[5], f[6], f[1]);
                default -> w.cover(new EntryKey(f[1], Kind.valueOf(f[4]), f[2]), EntryResult.valueOf(f[3] + "_ELIGIBLE"));
            }
        }
        return w;
    }

    static List<String[]> rows(String file) {
        try (InputStream in = GoldenCases.class.getResourceAsStream(file)) {
            return new String(in.readAllBytes(), StandardCharsets.UTF_8).lines().filter(l -> !l.startsWith("#")).map(l -> l.split("\t")).toList();
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }
}
