package io.identivyr.platform.security.metrics;

import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicLongArray;
import java.util.concurrent.atomic.LongAdder;
import java.util.function.Supplier;

/**
 * The operational measures of one process (NFR-005, NFR-022), written in the Prometheus text format 0.0.4.
 *
 * <p>A label can only have the values given when its measure is made; anything else becomes {@link #OTHER}. No name of a
 * person, account, resource or operation can therefore reach a measure, and the number of series is bounded.
 */
public final class Metrics {

    public static final String OTHER = "other";

    /** A label and all the values that it can have. */
    public record Label(String name, List<String> values) {
        public Label {
            values = List.copyOf(values);
        }

        public static Label of(String name, String... values) {
            return new Label(name, List.of(values));
        }

        private String closed(String value) {
            return values.contains(value) ? value : OTHER;
        }
    }

    private interface Measure {
        void write(StringBuilder out);
    }

    private final List<Measure> measures = new CopyOnWriteArrayList<>();

    /** How often something happened, and how long it took. {@code limits}: the upper ends of the buckets, in seconds. */
    public final class Timer implements Measure {

        private final String name;
        private final String help;
        private final double[] limits;
        private final List<Label> labels;
        private final Map<String, Series> series = new ConcurrentHashMap<>();

        private final class Series {
            final AtomicLongArray buckets = new AtomicLongArray(limits.length + 1);
            final LongAdder nanos = new LongAdder();
        }

        private Timer(String name, String help, double[] limits, List<Label> labels) {
            this.name = name;
            this.help = help;
            this.limits = limits.clone();
            this.labels = List.copyOf(labels);
        }

        /** One value for each label, in their order. */
        public void record(Duration took, String... values) {
            Series s = series.computeIfAbsent(text(labels, values), k -> new Series());
            double seconds = took.toNanos() / 1e9;
            int bucket = 0;
            while (bucket < limits.length && seconds > limits[bucket]) {
                bucket++;
            }
            s.buckets.incrementAndGet(bucket);
            s.nanos.add(took.toNanos());
        }

        @Override
        public void write(StringBuilder out) {
            head(out, name, help, "histogram");
            new TreeMap<>(series).forEach((labelled, s) -> {
                long count = 0;
                for (int i = 0; i <= limits.length; i++) {
                    count += s.buckets.get(i);
                    line(out, name + "_bucket", labelled + (labelled.isEmpty() ? "" : ",") + "le=\"" + (i < limits.length ? limits[i] : "+Inf") + "\"", count);
                }
                line(out, name + "_sum", labelled, s.nanos.sum() / 1e9);
                line(out, name + "_count", labelled, count);
            });
        }
    }

    public Timer timer(String name, String help, double[] limits, Label... labels) {
        Timer timer = new Timer(name, help, limits, Arrays.asList(labels));
        measures.add(timer);
        return timer;
    }

    /**
     * A number for each value of a label, read when the measures are asked for. One that cannot be read is left out: its
     * absence is visible, a zero would be false.
     */
    public void gauge(String name, String help, Label label, Supplier<Map<String, Long>> values) {
        numbers("gauge", name, help, label, values);
    }

    /** As {@link #gauge}, for numbers that only grow while the process runs. */
    public void counter(String name, String help, Label label, Supplier<Map<String, Long>> values) {
        numbers("counter", name, help, label, values);
    }

    private void numbers(String type, String name, String help, Label label, Supplier<Map<String, Long>> values) {
        measures.add(out -> {
            Map<String, Long> closed = new TreeMap<>();
            label.values().forEach(v -> closed.put(v, 0L));
            try {
                values.get().forEach((value, number) -> closed.merge(label.closed(value), number, Long::sum));
            } catch (RuntimeException e) {
                return;
            }
            head(out, name, help, type);
            closed.forEach((value, number) -> line(out, name, label.name() + "=\"" + value + "\"", number));
        });
    }

    String text() {
        StringBuilder out = new StringBuilder();
        measures.forEach(m -> m.write(out));
        return out.toString();
    }

    private static String text(List<Label> labels, String[] values) {
        if (values.length != labels.size()) {
            throw new IllegalArgumentException("a value for each label is required");
        }
        List<String> pairs = new ArrayList<>();
        for (int i = 0; i < values.length; i++) {
            pairs.add(labels.get(i).name() + "=\"" + labels.get(i).closed(values[i]) + "\"");
        }
        return String.join(",", pairs);
    }

    private static void head(StringBuilder out, String name, String help, String type) {
        out.append("# HELP ").append(name).append(' ').append(help).append("\n# TYPE ").append(name).append(' ').append(type).append('\n');
    }

    private static void line(StringBuilder out, String name, String labels, Number value) {
        out.append(name);
        if (!labels.isEmpty()) {
            out.append('{').append(labels).append('}');
        }
        out.append(' ').append(value).append('\n');
    }
}
