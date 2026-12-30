package io.identivyr.app.core.access;

import io.identivyr.app.core.identity.IdentityProperties;
import io.identivyr.app.core.identity.IdentityService;
import io.identivyr.platform.security.metrics.Metrics;
import io.identivyr.app.core.observation.ConnectorAuthorization;
import io.identivyr.app.core.observation.ObservationIngestProperties;
import io.identivyr.app.core.observation.ObservationIngestProperties.Client;
import io.identivyr.app.core.observation.ObservationIngestProperties.Grant;
import io.identivyr.app.core.observation.ObservationIngestProperties.Instance;
import io.identivyr.app.core.projection.JdbcCurrentStateProjection;
import io.identivyr.app.core.projection.ProjectionProperties;
import io.identivyr.identity.Results.CorrelationResult;
import io.identivyr.identity.Results.Scan;
import io.identivyr.identity.Results.SourceResult;
import io.identivyr.observation.projection.CurrentStateProjection.ObjectKey;
import io.identivyr.observation.projection.CurrentStateProjection.RelationshipKey;
import io.identivyr.observation.projection.Projection.ObjectState;
import io.identivyr.observation.projection.Projection.RelationshipState;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.TreeMap;
import java.util.function.Supplier;
import javax.sql.DataSource;
import tools.jackson.databind.json.JsonMapper;

/**
 * One version of the core, for {@code AnswersIT}: loaded twice, by a class loader of its own each, once with the classes before the
 * change and once with those after it. Everything that goes in or out is of the JDK, so the two never meet.
 */
public final class AnswersITSide {

    private static final JsonMapper JSON = JsonMapper.builder().build();

    private AnswersITSide() {
    }

    /**
     * @param instances id, source, connector type, identity, and grants of partition, object types and relationship types
     * @param questions the kind, and the question as the API receives it
     * @return every answer whole, by what was asked
     */
    @SuppressWarnings("unchecked")
    public static Map<String, String> answers(DataSource data, Instant now, List<Object[]> instances, List<String[]> questions, int page, int items) {
        List<Instance> configured = new ArrayList<>();
        for (Object[] i : instances) {
            boolean kubernetes = i[2].equals("kubernetes");
            List<Grant> grants = ((List<Object[]>) i[4]).stream().map(g -> new Grant(List.of((String) g[0]), (List<String>) g[1], (List<String>) g[2])).toList();
            configured.add(new Instance((String) i[0], (String) i[1], (String) i[2], List.of("FULL"), grants, kubernetes ? List.of("POINT_IN_TIME") : List.of(),
                    kubernetes ? List.of("FULL_DISCOVERY", "POINT_IN_TIME_READ") : List.of("FULL_DISCOVERY"), (String) i[3]));
        }
        ConnectorAuthorization authorization = new ConnectorAuthorization(new ObservationIngestProperties(false, null, false, null, null, null, null, null,
                List.of(new Client("spiffe://identivyr.lab/read-plane/projection-it", configured)), null, Duration.ofMinutes(15)));
        var projection = new JdbcCurrentStateProjection(data, authorization, new ProjectionProperties(null, null, null), Duration.ofMinutes(15), Clock.fixed(now, ZoneOffset.UTC));
        Map<String, String> out = new LinkedHashMap<>();

        for (Object[] i : instances) {
            String source = (String) i[1];
            out.put("projection of " + source, said(() -> projection.read(session -> {
                StringBuilder all = new StringBuilder(session.context() + "\n" + session.source(source) + "\n" + session.coverage(source) + "\n");
                List<ObjectState> objects;
                for (Optional<ObjectKey> after = Optional.empty(); !(objects = session.objects(source, after, page)).isEmpty();
                        after = Optional.of(new ObjectKey(objects.getLast().type(), objects.getLast().nativeId()))) {
                    objects.forEach(o -> all.append(o.applicableVersion() == null ? "" : new TreeMap<>(o.applicableVersion().facts())).append(withoutFacts(o)).append('\n'));
                }
                List<RelationshipState> links;
                for (Optional<RelationshipKey> after = Optional.empty(); !(links = session.relationships(source, after, page)).isEmpty();
                        after = Optional.of(new RelationshipKey(links.getLast().type(), links.getLast().from().type(), links.getLast().from().nativeId(),
                                links.getLast().to().type(), links.getLast().to().nativeId()))) {
                    links.forEach(r -> all.append(r).append('\n'));
                }
                return all.toString();
            })));
        }

        String hr = source(instances, "hr-csv");
        String directory = source(instances, "active-directory");
        IdentityService identities = new IdentityService(projection, new IdentityProperties(hr, true,
                List.of(new IdentityProperties.Rule("r", true, true, directory, "ad.user", List.of("employee_id"), hr, "comparison", "synthetic-laboratory")),
                new IdentityProperties.Bounds(null, null, null, null, null, null, null, null, null, page), null));
        out.put("identities", said(() -> identities(identities.evaluate())));

        AccessApiConfiguration api = new AccessApiConfiguration();
        QuestionReader reader = api.accessQuestionReader();
        SourceLoader loader = new SourceLoader(projection, new SourceLoader.Bounds(100, items, 10_000, page, Duration.ofMinutes(5)));
        AccessEvaluationService service = new AccessEvaluationService(loader, projection, List.of(), identities, new Metrics(), new AccessApiProperties(null, null));
        List<String> people = new ArrayList<>();
        try {
            identities.evaluate().identities().forEach(p -> people.add(p.identityId()));
        } catch (RuntimeException e) {
            // Its refusal is compared above.
        }
        int n = 0;
        for (String[] q : questions) {
            byte[] body = named(q[1], people).getBytes(StandardCharsets.UTF_8);
            // The digest of the correlation covers its version, which changed.
            out.put(n++ + " " + q[0] + " " + q[1], said(() -> JSON.writeValueAsString(switch (q[0]) {
                case "forward" -> {
                    AccessQuestion read = reader.read(body);
                    yield service.evaluate(read, ASKER).document(read);
                }
                case "inverse" -> {
                    InverseQuestion read = reader.readInverse(body);
                    yield AccessDocuments.inverse(read, service.evaluate(read, ASKER));
                }
                case "reach" -> {
                    ReachQuestion read = reader.readReach(body);
                    yield service.evaluate(read, ASKER).document(read);
                }
                case "steps" -> {
                    StepsQuestion read = reader.readSteps(body);
                    yield service.evaluate(read, ASKER).document(read);
                }
                default -> throw new IllegalArgumentException(q[0]);
            })).replaceAll("sha256:[0-9a-f]{64}|(?<=\")[0-9a-f]{64}(?=\")", q[1].contains("PERSON-") ? "a digest" : "$0"));
        }
        out.put("privileged-report", said(() -> JSON.writeValueAsString(PrivilegedReport.report(projection, loader, PrivilegedReport.Options.of(new String[0]), Optional.empty()))));
        for (Object[] i : instances) {
            if (i[2].equals("kubernetes")) {
                out.put("inverse report of " + i[1], said(() -> JSON.writeValueAsString(InverseAccessReport.report(loader,
                        new InverseAccessReport.Question((String) i[1], "get", "k8s.resource-request", "[\"\",\"pods\",\"\",\"ns0\",\"\"]"), 1000, 20_000_000))));
            }
        }
        return out;
    }

    private static final Asker ASKER = new Asker("comparison", () -> true);

    private static String named(String question, List<String> people) {
        for (int i = 11; i >= 0; i--) {
            question = question.replace("PERSON-" + i, i < people.size() ? people.get(i) : "nobody");
        }
        return question;
    }

    private static String withoutFacts(ObjectState o) {
        // Their order in a map is of no meaning, and can differ.
        String facts = o.applicableVersion() == null ? "" : o.applicableVersion().facts().toString();
        return o.toString().replace("facts=" + facts, "facts");
    }

    private static String source(List<Object[]> instances, String type) {
        return instances.stream().filter(i -> i[2].equals(type)).map(i -> (String) i[1]).findFirst().orElse(null);
    }

    /** The whole result but what is declared to change: how much was read, the version, and the two digests that cover them. */
    private static String identities(CorrelationResult r) {
        Scan s = r.scan();
        return List.of(r.context().evaluatedAt(), r.context().projectionConfigurationDigest(), r.context().epochs(), r.context().identityConfigurationDigest(), r.context().rules(),
                r.authoritativeSource(), r.sources().stream().map(AnswersITSide::withoutScanned).toList(), r.identities(), r.principals(), r.references(), r.claimantGroups(),
                s.anchors(), s.principals(), s.claims(), r.semanticDigest()).toString();
    }

    private static String withoutScanned(SourceResult s) {
        return s.toString().replaceFirst("objectsScanned=[0-9]+", "objectsScanned");
    }

    /** A refusal is an answer too, and has to be the same. */
    private static String said(Supplier<String> work) {
        try {
            return work.get();
        } catch (AccessRefusal e) {
            return "REFUSED " + e.kind() + " " + e.code() + " " + e.getMessage();
        } catch (RuntimeException e) {
            return "FAILED " + e;
        }
    }
}
