package io.identivyr.platform.security.requests;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.concurrent.atomic.AtomicLong;
import org.junit.jupiter.api.Test;

class AllowancesTest {

    private static final long SECOND = 1_000_000_000L;
    private final AtomicLong clock = new AtomicLong(-5 * SECOND); // System.nanoTime can be negative

    private Allowances of(double perSecond, int atOnce, int maxKeys) {
        return new Allowances(perSecond, atOnce, maxKeys, clock::get);
    }

    @Test
    void someAtOnceThenSoManyASecond() {
        Allowances a = of(2, 3, 10);
        assertThat(new long[] {a.take("x"), a.take("x"), a.take("x"), a.take("x")}).containsExactly(0, 0, 0, 1);
        clock.addAndGet(SECOND / 2);
        assertThat(new long[] {a.take("x"), a.take("x")}).containsExactly(0, 1);
        clock.addAndGet(100 * SECOND);
        assertThat(new long[] {a.take("x"), a.take("x"), a.take("x"), a.take("x")}).as("never more than at once").containsExactly(0, 0, 0, 1);
    }

    @Test
    void saysWhenToComeBack() {
        Allowances a = of(1.0 / 60, 1, 10);
        a.take("x");
        assertThat(a.take("x")).isEqualTo(60);
        clock.addAndGet(59 * SECOND);
        assertThat(a.take("x")).isEqualTo(1);
        clock.addAndGet(SECOND);
        assertThat(a.take("x")).isZero();
    }

    @Test
    void aRefusalCostsNothing() {
        Allowances a = of(1, 1, 10);
        a.take("x");
        for (int i = 0; i < 100; i++) {
            assertThat(a.take("x")).isPositive();
        }
        clock.addAndGet(SECOND);
        assertThat(a.take("x")).isZero();
    }

    @Test
    void oneDoesNotTakeFromAnother() {
        Allowances a = of(1, 1, 10);
        a.take("x");
        assertThat(a.take("x")).isPositive();
        assertThat(a.take("y")).isZero();
    }

    @Test
    void theTableIsBoundedAndNobodyGainsByFillingIt() {
        Allowances a = of(1, 2, 3);
        a.take("used");
        a.take("used");
        a.take("b");
        a.take("c");
        assertThat(a.take("d")).as("new ones share one").isZero();
        assertThat(a.take("e")).isZero();
        assertThat(a.take("f")).isPositive();
        assertThat(a.size()).isEqualTo(3);
        assertThat(a.take("used")).as("who had used it all is still known").isPositive();
        clock.addAndGet(SECOND);
        assertThat(a.take("g")).as("b and c are as new, so they were forgotten").isZero();
        assertThat(a.size()).isEqualTo(2);
        assertThat(a.take("used")).isZero();
        assertThat(a.take("used")).as("one second gave one").isPositive();
    }

    @Test
    void nobodyIsKeptLongerThanTheCountNeeds() {
        Allowances a = of(1, 100, 1000);
        for (int i = 0; i < 100; i++) {
            a.take("used");
        }
        a.take("once");
        clock.addAndGet(59 * SECOND);
        a.take("x");
        clock.addAndGet(SECOND);
        a.take("x");
        assertThat(a.size()).as("once is forgotten; used is not full yet, and x has just asked").isEqualTo(2);
        clock.addAndGet(60 * SECOND);
        a.take("x");
        assertThat(a.size()).isEqualTo(1);
    }

    @Test
    void theTableIsSearchedOnceASecondAtMost() {
        Allowances a = of(1000, 1, 1);
        a.take("x");
        assertThat(a.take("y")).isZero(); // searched now: x is not full yet
        clock.addAndGet(SECOND / 100);
        assertThat(a.take("z")).isZero();
        assertThat(a.take("y")).as("z took it from what y and z share: x, full again, was not forgotten").isPositive();
        assertThat(a.take("x")).isZero();
        clock.addAndGet(SECOND);
        a.take("z");
        assertThat(a.take("z")).as("z has one of its own").isPositive();
        assertThat(a.take("y")).as("and y shares").isZero();
    }
}
