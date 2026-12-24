package io.identivyr.access.properties;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.identivyr.access.properties.Properties.Evaluator;
import io.identivyr.access.properties.Properties.Property;
import io.identivyr.access.properties.Properties.Run;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;
import java.util.TreeMap;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

/**
 * The gate of OD-13: the reference evaluator meets every property, every property rejects its negative
 * control, and the cases that make the property worth something did occur. The seed is fixed; another one
 * can be given with {@code -Didentivyr.access.properties.seed}. Report: {@code target/property-kit.md}.
 */
class PropertyKitTest {

    static final long SEED = Long.getLong("identivyr.access.properties.seed", 20261222L);
    private static final Map<Property, String> REPORT = new TreeMap<>();

    /** What every evaluator of a domain will have to pass, through its own adapter. */
    static Run verify(Property p, Evaluator evaluator, Evaluator control, long seed) {
        Run good = p.run(evaluator, seed);
        assertThat(good.violations()).as("%s (%s), seed %s", p, p.title, seed).isZero();
        assertThat(good.seen().keySet()).as("%s: classes of cases that must occur", p).containsAll(p.required);
        assertThat(p.run(control, seed).violations())
                .as("%s accepts its negative control: it no longer checks anything", p).isPositive();
        return good;
    }

    @ParameterizedTest
    @EnumSource(Property.class)
    @DisplayName("The reference evaluator holds the property, and its broken variant does not")
    void property(Property p) {
        Run good = verify(p, ReferenceEvaluator::reference, p.control(), SEED);
        REPORT.put(p, "| %s | %s | %d | 0 | %d | %s |%n".formatted(p, p.title, p.cases, p.run(p.control(), SEED).violations(),
                good.seen()));
    }

    @ParameterizedTest
    @EnumSource(Property.class)
    @DisplayName("The kit itself fails when a negative control is not detected, or when the evaluator is broken")
    void kitDetectsItsOwnWeakening(Property p) {
        assertThatThrownBy(() -> verify(p, ReferenceEvaluator::reference, ReferenceEvaluator::reference, SEED))
                .isInstanceOf(AssertionError.class).hasMessageContaining("negative control");
        assertThatThrownBy(() -> verify(p, p.control(), p.control(), SEED)).isInstanceOf(AssertionError.class)
                .hasMessageContaining(p.title);
    }

    @ParameterizedTest
    @EnumSource(Property.class)
    @DisplayName("The same seed gives the same cases")
    void deterministic(Property p) {
        assertThat(p.run(ReferenceEvaluator::reference, SEED)).isEqualTo(p.run(ReferenceEvaluator::reference, SEED));
    }

    @Test
    @DisplayName("There are exactly nine properties")
    void nine() {
        assertThat(Property.values()).extracting(Enum::name).containsExactly("P1", "P2", "P3", "P4", "P5", "P6", "P7", "P8", "P9");
    }

    @AfterAll
    static void report() throws IOException {
        StringBuilder out = new StringBuilder("# Property kit of the access module (M2-3)\n\nSeed: ").append(SEED)
                .append(". A generic model: not the semantics of any target.\n\n")
                .append("| Property | What it says | Generated cases | Violations | Violations of the negative control | Questions |\n")
                .append("| --- | --- | --- | --- | --- | --- |\n");
        REPORT.values().forEach(out::append);
        Files.writeString(Path.of("target", "property-kit.md"), out.toString());
    }
}
