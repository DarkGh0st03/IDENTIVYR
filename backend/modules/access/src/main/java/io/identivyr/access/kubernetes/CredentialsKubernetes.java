package io.identivyr.access.kubernetes;

import io.identivyr.access.EntityRef;
import io.identivyr.observation.projection.Projection.Applicability;
import io.identivyr.observation.projection.Projection.LatestObservation;
import io.identivyr.observation.projection.Projection.ObjectState;
import io.identivyr.observation.projection.Projection.SourceState;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * The Secrets a ServiceAccount refers to, as credential metadata (FR-005, FR-066, FR-067), for the {@code
 * credentials-report} command. A Kubernetes credential here is a <em>Secret named by a ServiceAccount</em>: nothing is
 * read from the Secret itself, because the right to see a Secret's metadata also gives its value (the mandate's rule). So
 * the type is "referenced, not observed", never "token", and a cited Secret may not even exist ("cited" is not "present").
 *
 * <p>It reads the ServiceAccount objects of the projection directly, not through {@link KubernetesFacts} (which does not
 * keep these fields), so nothing under this package changes. The connector stores the two name lists as a JSON array
 * split into chunks {@code name}, {@code name_2}, … of at most {@code MAX_VALUE_LENGTH}; {@link #decode} rebuilds and
 * parses them, and a malformed value is treated as unreadable (named in {@code missing}), never guessed.
 */
public final class CredentialsKubernetes {

    static final String SERVICE_ACCOUNT = "k8s.service-account";
    /** Mirrors the connector's chunk cap for a list fact. */
    static final int MAX_CHUNKS = 4;
    private static final Set<Applicability> USABLE = Set.of(Applicability.CONTEMPORARY, Applicability.UNCERTAIN);

    /**
     * One referenced Secret of one ServiceAccount (one row).
     *
     * @param field where the reference comes from: {@code secrets} or {@code imagePullSecrets}, which says the use, not the type
     * @param automount whether the ServiceAccount's token is auto-mounted; {@code null} if not read
     */
    public record Credential(EntityRef subject, String subjectName, String namespace, String secretName, String field, Boolean automount,
            Applicability applicability, LatestObservation observation) {
    }

    public record Missing(EntityRef subject, String reason, String detail) {
    }

    public record Report(List<Credential> credentials, List<Missing> missing) {
    }

    /** One row per (ServiceAccount, referenced Secret); a ServiceAccount whose facts were not read is named in missing. */
    public Report of(SourceState source, Collection<ObjectState> objects) {
        List<Credential> credentials = new ArrayList<>();
        List<Missing> missing = new ArrayList<>();
        objects.stream().filter(o -> SERVICE_ACCOUNT.equals(o.type())).filter(o -> o.applicability() != Applicability.NOT_OBSERVED_IN_COMPLETE_RUN)
                .sorted(Comparator.comparing(ObjectState::partition, Comparator.nullsLast(Comparator.naturalOrder()))
                        .thenComparing(ObjectState::nativeId))
                .forEach(o -> {
                    Map<String, String> facts = o.applicableVersion() == null ? Map.of() : o.applicableVersion().facts();
                    EntityRef sa = new EntityRef(source.source(), SERVICE_ACCOUNT, o.nativeId());
                    String name = facts.get("name");
                    boolean usable = USABLE.contains(o.applicability()) && o.latestObservation() != null;
                    if (name == null || !usable) {
                        missing.add(new Missing(sa, "k8s-service-account-not-read",
                                "the service account " + o.nativeId() + " was referenced but its own facts were not read"));
                        return;
                    }
                    String namespace = o.partition() == null ? null : o.partition().replaceFirst("^namespace:", "");
                    Boolean automount = bool(facts.get("automount"));
                    boolean unreadable = false;
                    List<String> secrets = decode(facts, "referenced_objects");
                    List<String> pulls = decode(facts, "image_pull_refs");
                    if (secrets == null || pulls == null) {
                        missing.add(new Missing(sa, "k8s-references-unreadable",
                                "the service account '" + name + "' has a Secret reference that could not be read"));
                        unreadable = true;
                    }
                    if (!unreadable) {
                        for (String secret : secrets) {
                            credentials.add(new Credential(sa, name, namespace, secret, "secrets", automount, o.applicability(), o.latestObservation()));
                        }
                        for (String secret : pulls) {
                            credentials.add(new Credential(sa, name, namespace, secret, "imagePullSecrets", automount, o.applicability(),
                                    o.latestObservation()));
                        }
                    }
                });
        return new Report(credentials, missing);
    }

    private static Boolean bool(String text) {
        return "true".equals(text) ? Boolean.TRUE : "false".equals(text) ? Boolean.FALSE : null;
    }

    /** Rebuild a chunked list fact and parse it; {@code List.of()} when absent, {@code null} when present but malformed. */
    static List<String> decode(Map<String, String> facts, String base) {
        String first = facts.get(base);
        if (first == null) {
            return List.of();
        }
        StringBuilder text = new StringBuilder(first);
        for (int i = 2; i <= MAX_CHUNKS; i++) {
            String part = facts.get(base + "_" + i);
            if (part == null) {
                break;
            }
            text.append(part);
        }
        return parseArray(text.toString());
    }

    /**
     * Parse the connector's own encoding: a JSON array of strings, escaping only {@code "}, {@code \} and control
     * characters as {@code \ u XXXX}. Returns {@code null} on anything else, so a value we cannot read is never guessed.
     */
    static List<String> parseArray(String s) {
        if (s == null || s.length() < 2 || s.charAt(0) != '[' || s.charAt(s.length() - 1) != ']') {
            return null;
        }
        List<String> out = new ArrayList<>();
        int i = 1;
        int end = s.length() - 1;
        boolean first = true;
        while (i < end) {
            if (first) {
                first = false;
            } else if (s.charAt(i) == ',') {
                i++;
            } else {
                return null;
            }
            if (i >= end || s.charAt(i) != '"') {
                return null;
            }
            i++;
            StringBuilder value = new StringBuilder();
            while (i < end && s.charAt(i) != '"') {
                char c = s.charAt(i);
                if (c == '\\') {
                    if (i + 1 >= end) {
                        return null;
                    }
                    char n = s.charAt(i + 1);
                    if (n == '"' || n == '\\') {
                        value.append(n);
                        i += 2;
                    } else if (n == 'u' && i + 5 < end) {
                        try {
                            value.append((char) Integer.parseInt(s.substring(i + 2, i + 6), 16));
                        } catch (NumberFormatException e) {
                            return null;
                        }
                        i += 6;
                    } else {
                        return null;
                    }
                } else {
                    value.append(c);
                    i++;
                }
            }
            if (i >= end) {
                return null; // unterminated string
            }
            out.add(value.toString());
            i++; // the closing quote
        }
        return out;
    }
}
