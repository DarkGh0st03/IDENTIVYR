package io.identivyr.observation;

import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;
import java.util.UUID;
import java.util.function.Function;

/**
 * The delivery format between the read plane and the core (version {@value #VERSION}), defined once
 * for both runtimes.
 *
 * <p>Version 2 (M1.2) adds the coverage boundary and claimed capabilities to the run start, the
 * partition to every observation, the partition and consistency to every coverage entry, and the
 * observed source identity to the completion. Version 1 is no longer accepted: the read plane and the
 * core are released together, and a version-1 delivery has no boundary to authorize.
 *
 * <p>Encoding turns a domain value into a plain tree of maps, lists, strings, integers, booleans and
 * nulls. {@link CanonicalJson} writes that tree as JSON. Decoding takes the tree produced by the
 * receiving runtime's JSON parser and rebuilds the domain value, strictly: every field must be
 * present with the right type, unknown fields are refused, and the domain constructors apply every
 * contract rule. Decoding errors are {@link InvalidObservationException}s that never repeat a value.
 */
public final class ObservationWireFormat {

    public static final int VERSION = 2;

    private ObservationWireFormat() {
    }

    // --- Run start ------------------------------------------------------------------------------

    public static Map<String, Object> encode(RunStart start) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("format", VERSION);
        m.put("run", start.run().toString());
        m.put("source", start.source().value());
        m.put("instance", start.instance().value());
        m.put("connectorType", start.connectorType());
        m.put("connectorVersion", start.connectorVersion());
        m.put("mode", start.mode().name());
        m.put("fromCursor", start.fromCursor().map(Cursor::value).orElse(null));
        m.put("boundary", encode(start.boundary()));
        m.put("capabilities", List.copyOf(new TreeSet<>(start.capabilities())));
        m.put("startedAt", start.startedAt().toString());
        return m;
    }

    /** The boundary as a plain tree; its canonical JSON identifies the boundary (equivalence). */
    public static Map<String, Object> encode(CoverageBoundary boundary) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("source", boundary.source().value());
        m.put("partitions", boundary.partitions().stream().map(p -> {
            Map<String, Object> e = new LinkedHashMap<>();
            e.put("partition", p.partition().value());
            e.put("types", p.types().stream().map(ObservationWireFormat::type).toList());
            return (Object) e;
        }).toList());
        m.put("filters", List.copyOf(boundary.filters()));
        return m;
    }

    /** Decodes a boundary tree strictly (also used by the core to read a stored boundary). */
    public static CoverageBoundary decodeBoundary(Object tree) {
        return decodeBoundary(Node.of(tree, "boundary"));
    }

    private static CoverageBoundary decodeBoundary(Node n) {
        n.only("boundary", "source", "partitions", "filters");
        return new CoverageBoundary(new SourceSystemKey(n.text("source")),
                n.list("partitions", CoverageBoundary.MAX_PARTITIONS, p -> {
                    p.only("partition scope", "partition", "types");
                    return new CoverageBoundary.PartitionScope(new Partition(p.text("partition")),
                            p.list("types", RunStart.MAX_SCOPE, ObservationWireFormat::decodeType));
                }),
                n.textList("filters", 8));
    }

    public static RunStart decodeRunStart(Object tree) {
        Node n = Node.root(tree, "run start", "format", "run", "source", "instance", "connectorType",
                "connectorVersion", "mode", "fromCursor", "boundary", "capabilities", "startedAt");
        n.format();
        List<String> capabilities = n.textList("capabilities", RunStart.MAX_CAPABILITIES);
        if (new HashSet<>(capabilities).size() != capabilities.size()) {
            throw new InvalidObservationException("capabilities holds a repeated value");
        }
        return new RunStart(RunId.parse(n.text("run")), new SourceSystemKey(n.text("source")),
                new ConnectorInstanceId(n.text("instance")), n.text("connectorType"), n.text("connectorVersion"),
                n.enumValue("mode", DiscoveryMode.class), n.optionalText("fromCursor").map(Cursor::new),
                decodeBoundary(n.child("boundary")), Set.copyOf(capabilities), n.instant("startedAt"));
    }

    // --- Batch ----------------------------------------------------------------------------------

    public static Map<String, Object> encode(ObservationBatch batch) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("format", VERSION);
        m.put("run", batch.run().toString());
        m.put("sequence", batch.sequence());
        m.put("objects", batch.objects().stream().map(ObservationWireFormat::object).toList());
        m.put("relationships", batch.relationships().stream().map(ObservationWireFormat::relationship).toList());
        return m;
    }

    public static ObservationBatch decodeBatch(Object tree) {
        Node n = Node.root(tree, "batch", "format", "run", "sequence", "objects", "relationships");
        n.format();
        return new ObservationBatch(RunId.parse(n.text("run")), n.integer("sequence"),
                n.list("objects", ObservationBatch.MAX_ITEMS, ObservationWireFormat::decodeObject),
                n.list("relationships", ObservationBatch.MAX_ITEMS, ObservationWireFormat::decodeRelationship));
    }

    private static Map<String, Object> object(ObjectObservation o) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", o.id().toString());
        m.put("object", ref(o.object()));
        m.put("facts", new LinkedHashMap<String, Object>(o.facts().values()));
        m.put("locator", o.locator().value());
        m.put("observedAt", o.observedAt().toString());
        m.put("uncertainties", o.uncertainties().stream().map(Enum::name).sorted().toList());
        m.put("partition", o.partition().value());
        return m;
    }

    private static ObjectObservation decodeObject(Node n) {
        n.only("object observation", "id", "object", "facts", "locator", "observedAt", "uncertainties", "partition");
        return new ObjectObservation(new ObservationId(n.uuid("id")), decodeRef(n.child("object")),
                new Facts(n.child("facts").textMap(Facts.MAX_ATTRIBUTES)), new SourceLocator(n.text("locator")),
                n.instant("observedAt"), n.enumSet("uncertainties", Uncertainty.class), new Partition(n.text("partition")));
    }

    private static Map<String, Object> relationship(RelationshipObservation r) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", r.id().toString());
        m.put("type", r.type().value());
        m.put("from", ref(r.from()));
        m.put("to", ref(r.to()));
        m.put("locator", r.locator().value());
        m.put("observedAt", r.observedAt().toString());
        m.put("uncertainties", r.uncertainties().stream().map(Enum::name).sorted().toList());
        m.put("partition", r.partition().value());
        return m;
    }

    private static RelationshipObservation decodeRelationship(Node n) {
        n.only("relationship observation", "id", "type", "from", "to", "locator", "observedAt", "uncertainties",
                "partition");
        return new RelationshipObservation(new ObservationId(n.uuid("id")), new RelationshipType(n.text("type")),
                decodeRef(n.child("from")), decodeRef(n.child("to")), new SourceLocator(n.text("locator")),
                n.instant("observedAt"), n.enumSet("uncertainties", Uncertainty.class), new Partition(n.text("partition")));
    }

    private static Map<String, Object> ref(SourceObjectRef ref) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("source", ref.source().value());
        m.put("type", ref.type().value());
        m.put("nativeId", ref.nativeId().value());
        return m;
    }

    private static SourceObjectRef decodeRef(Node n) {
        n.only("object reference", "source", "type", "nativeId");
        return SourceObjectRef.of(n.text("source"), n.text("type"), n.text("nativeId"));
    }

    // --- Completion -----------------------------------------------------------------------------

    public static Map<String, Object> encode(RunCompletion c) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("format", VERSION);
        m.put("run", c.run().toString());
        m.put("outcome", c.outcome().name());
        m.put("consistency", c.consistency().name());
        m.put("batchCount", c.batchCount());
        m.put("objectCount", c.objectCount());
        m.put("relationshipCount", c.relationshipCount());
        m.put("coverage", c.coverage().stream().map(ObservationWireFormat::coverage).toList());
        m.put("problems", c.problems().stream().map(ObservationWireFormat::problem).toList());
        m.put("nextCursor", c.nextCursor().map(Cursor::value).orElse(null));
        m.put("sourceVersion", c.sourceVersion().orElse(null));
        m.put("sourceIdentity", c.sourceIdentity().orElse(null));
        m.put("finishedAt", c.finishedAt().toString());
        return m;
    }

    public static RunCompletion decodeCompletion(Object tree) {
        Node n = Node.root(tree, "run completion", "format", "run", "outcome", "consistency", "batchCount",
                "objectCount", "relationshipCount", "coverage", "problems", "nextCursor", "sourceVersion",
                "sourceIdentity", "finishedAt");
        n.format();
        return new RunCompletion(RunId.parse(n.text("run")), n.enumValue("outcome", RunOutcome.class),
                n.enumValue("consistency", ConsistencyClass.class), n.integer("batchCount"), n.count("objectCount"),
                n.count("relationshipCount"),
                n.list("coverage", CoverageBoundary.MAX_ENTRIES, ObservationWireFormat::decodeCoverage),
                n.list("problems", RunCompletion.MAX_PROBLEMS, ObservationWireFormat::decodeProblem),
                n.optionalText("nextCursor").map(Cursor::new), n.optionalText("sourceVersion"),
                n.optionalText("sourceIdentity"), n.instant("finishedAt"));
    }

    private static Map<String, Object> coverage(Coverage c) {
        Map<String, Object> m = type(c.type());
        m.put("partition", c.partition().value());
        m.put("status", c.status().name());
        m.put("consistency", c.consistency().name());
        m.put("observed", c.observed());
        m.put("rejected", c.rejected());
        return m;
    }

    private static Coverage decodeCoverage(Node n) {
        n.only("coverage", "kind", "type", "partition", "status", "consistency", "observed", "rejected");
        return new Coverage(new Partition(n.text("partition")), decodeTypeFields(n),
                n.enumValue("status", CoverageStatus.class), n.enumValue("consistency", ConsistencyClass.class),
                n.count("observed"), n.count("rejected"));
    }

    private static Map<String, Object> problem(Problem p) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("class", p.errorClass().name());
        m.put("code", p.code());
        m.put("locator", p.locator().map(SourceLocator::value).orElse(null));
        m.put("occurrences", p.occurrences());
        return m;
    }

    private static Problem decodeProblem(Node n) {
        n.only("problem", "class", "code", "locator", "occurrences");
        return new Problem(n.enumValue("class", ErrorClass.class), n.text("code"),
                n.optionalText("locator").map(SourceLocator::new), n.count("occurrences"));
    }

    private static Map<String, Object> type(ObservedType type) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("kind", type instanceof ObjectType ? "object" : "relationship");
        m.put("type", type.value());
        return m;
    }

    private static ObservedType decodeType(Node n) {
        n.only("observed type", "kind", "type");
        return decodeTypeFields(n);
    }

    private static ObservedType decodeTypeFields(Node n) {
        String kind = n.text("kind");
        return switch (kind) {
            case "object" -> new ObjectType(n.text("type"));
            case "relationship" -> new RelationshipType(n.text("type"));
            default -> throw new InvalidObservationException("kind must be object or relationship");
        };
    }

    // --- Tree access ----------------------------------------------------------------------------

    /** A JSON object node with strict field access. */
    private record Node(Map<?, ?> fields, String what) {

        static Node root(Object tree, String what, String... allowed) {
            Node n = of(tree, what);
            n.only(what, allowed);
            return n;
        }

        static Node of(Object value, String what) {
            if (!(value instanceof Map<?, ?> map)) {
                throw new InvalidObservationException(what + " must be a JSON object");
            }
            return new Node(map, what);
        }

        void only(String name, String... allowed) {
            Set<String> permitted = Set.of(allowed);
            for (Object key : fields.keySet()) {
                if (!(key instanceof String k) || !permitted.contains(k)) {
                    throw new InvalidObservationException(name + " has an unknown field");
                }
            }
            for (String key : allowed) {
                if (!fields.containsKey(key)) {
                    throw new InvalidObservationException(name + " lacks the field " + key);
                }
            }
        }

        void format() {
            if (integer("format") != VERSION) {
                throw new InvalidObservationException(what + " has an unsupported format version");
            }
        }

        Object raw(String key) {
            if (!fields.containsKey(key)) {
                throw new InvalidObservationException(what + " lacks the field " + key);
            }
            return fields.get(key);
        }

        String text(String key) {
            if (!(raw(key) instanceof String s)) {
                throw new InvalidObservationException(key + " must be a string");
            }
            return s;
        }

        Optional<String> optionalText(String key) {
            Object value = raw(key);
            if (value == null) {
                return Optional.empty();
            }
            if (!(value instanceof String s)) {
                throw new InvalidObservationException(key + " must be a string or null");
            }
            return Optional.of(s);
        }

        long count(String key) {
            Object value = raw(key);
            if (!(value instanceof Integer || value instanceof Long)) {
                throw new InvalidObservationException(key + " must be an integer");
            }
            return ((Number) value).longValue();
        }

        int integer(String key) {
            long value = count(key);
            if (value < Integer.MIN_VALUE || value > Integer.MAX_VALUE) {
                throw new InvalidObservationException(key + " is out of range");
            }
            return (int) value;
        }

        UUID uuid(String key) {
            String s = text(key);
            try {
                if (s.length() != 36) {
                    throw new IllegalArgumentException();
                }
                return UUID.fromString(s);
            } catch (IllegalArgumentException e) {
                throw new InvalidObservationException(key + " must be a UUID");
            }
        }

        Instant instant(String key) {
            String s = text(key);
            try {
                if (s.length() > 40) {
                    throw new InvalidObservationException(key + " must be an ISO-8601 instant");
                }
                return Instant.parse(s);
            } catch (DateTimeParseException e) {
                throw new InvalidObservationException(key + " must be an ISO-8601 instant");
            }
        }

        <E extends Enum<E>> E enumValue(String key, Class<E> type) {
            String s = text(key);
            for (E constant : type.getEnumConstants()) {
                if (constant.name().equals(s)) {
                    return constant;
                }
            }
            throw new InvalidObservationException(key + " has an unknown value");
        }

        <E extends Enum<E>> Set<E> enumSet(String key, Class<E> type) {
            if (!(raw(key) instanceof List<?> list)) {
                throw new InvalidObservationException(key + " must be a list");
            }
            Set<E> result = EnumSet.noneOf(type);
            for (Object item : list) {
                if (!(item instanceof String s)) {
                    throw new InvalidObservationException(key + " must hold strings");
                }
                E value = null;
                for (E constant : type.getEnumConstants()) {
                    if (constant.name().equals(s)) {
                        value = constant;
                    }
                }
                if (value == null || !result.add(value)) {
                    throw new InvalidObservationException(key + " holds an unknown or repeated value");
                }
            }
            return result;
        }

        List<String> textList(String key, int max) {
            if (!(raw(key) instanceof List<?> items)) {
                throw new InvalidObservationException(key + " must be a list");
            }
            if (items.size() > max) {
                throw new InvalidObservationException(key + " exceeds " + max + " entries");
            }
            List<String> result = new ArrayList<>(items.size());
            for (Object item : items) {
                if (!(item instanceof String s)) {
                    throw new InvalidObservationException(key + " must hold strings");
                }
                result.add(s);
            }
            return result;
        }

        Node child(String key) {
            return Node.of(raw(key), key);
        }

        Map<String, String> textMap(int max) {
            if (fields.size() > max) {
                throw new InvalidObservationException(what + " exceeds " + max + " entries");
            }
            Map<String, String> result = new LinkedHashMap<>();
            fields.forEach((k, v) -> {
                if (!(k instanceof String key) || !(v instanceof String value)) {
                    throw new InvalidObservationException(what + " must map names to strings");
                }
                result.put(key, value);
            });
            return result;
        }

        <T> List<T> list(String key, int max, Function<Node, T> decoder) {
            if (!(raw(key) instanceof List<?> items)) {
                throw new InvalidObservationException(key + " must be a list");
            }
            if (items.size() > max) {
                throw new InvalidObservationException(key + " exceeds " + max + " entries");
            }
            List<T> result = new ArrayList<>(items.size());
            for (Object item : items) {
                result.add(decoder.apply(Node.of(item, key)));
            }
            return result;
        }
    }
}
