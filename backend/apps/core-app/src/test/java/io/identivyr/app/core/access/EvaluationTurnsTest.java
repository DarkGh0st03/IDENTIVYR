package io.identivyr.app.core.access;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.time.Duration;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Random;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

/** The line in front of the only place for access evaluations (ADR-056 §10). */
@Timeout(60)
class EvaluationTurnsTest {

    private final EvaluationTurns turns = new EvaluationTurns(3, Duration.ofSeconds(20));
    private final List<Thread> threads = new ArrayList<>();

    @AfterEach
    void nobodyIsLeft() throws InterruptedException {
        for (Thread t : threads) {
            t.join(5_000);
            assertThat(t.isAlive()).isFalse();
        }
    }

    @Test
    @DisplayName("Turns come in order of arrival, and whoever comes when the place is handed on does not get in between")
    void inOrderOfArrival() throws Exception {
        assertThat(turns.tryEnter()).isTrue();
        List<String> order = Collections.synchronizedList(new ArrayList<>());
        List<CompletableFuture<Boolean>> all = new ArrayList<>();
        for (String who : List.of("a", "b", "c")) {
            all.add(ask(turns, new Asker(who, () -> true), () -> order.add(who)));
            waitFor(turns, all.size());
        }
        turns.leave();
        // Before a, b and c had the time to do anything the place is a's, not free.
        while (all.stream().anyMatch(f -> !f.isDone())) {
            if (turns.tryEnter()) {
                order.add("in between");
                turns.leave();
                break;
            }
        }
        for (CompletableFuture<Boolean> f : all) {
            assertThat(f.get(5, TimeUnit.SECONDS)).isTrue();
        }
        assertThat(order.subList(0, 3)).containsExactly("a", "b", "c");
        assertThat(free(turns)).isTrue();
    }

    @Test
    @DisplayName("Four who ask without pauses are all served, in the order in which they are in the line")
    void nobodyIsKeptOut() throws Exception {
        List<String> served = Collections.synchronizedList(new ArrayList<>());
        AtomicBoolean end = new AtomicBoolean();
        for (String who : List.of("a", "b", "c", "d")) {
            start(() -> {
                while (!end.get()) {
                    if (turns.enter(new Asker(who, () -> true))) {
                        served.add(who);
                        // The one served before comes back behind the others before the place is handed on, however long its
                        // thread stands still. So the order of arrival is known: it is the order of the last three turns.
                        while (turns.waiting() < 3 && !end.get()) {
                            pause(1);
                        }
                        turns.leave();
                    }
                }
            });
        }
        try {
            long limit = System.nanoTime() + TimeUnit.SECONDS.toNanos(20);
            while (served.size() < 80) {
                assertThat(System.nanoTime()).as("served until now: %s", served.size()).isLessThan(limit);
                pause(5);
            }
        } finally {
            end.set(true);
        }
        List<String> first = List.copyOf(served).subList(0, 80); // the last ones may still be added
        assertThat(first.subList(0, 4)).containsExactlyInAnyOrder("a", "b", "c", "d");
        // Whoever was served is the last in the line, so the four turns repeat themselves.
        assertThat(first.subList(4, 80)).isEqualTo(first.subList(0, 76));
    }

    @Test
    @DisplayName("Line and wait are limited, and an account has one place in the line")
    void limits() throws Exception {
        assertThat(turns.tryEnter()).isTrue();
        CompletableFuture<Boolean> a = ask(turns, new Asker("a", () -> true), () -> { });
        waitFor(turns, 1);
        long start = System.nanoTime();
        assertThat(turns.enter(new Asker("a", () -> true))).as("a second one of the same account").isFalse();
        CompletableFuture<Boolean> b = ask(turns, new Asker("b", () -> true), () -> { });
        CompletableFuture<Boolean> c = ask(turns, new Asker("c", () -> true), () -> { });
        waitFor(turns, 3);
        assertThat(turns.enter(new Asker("d", () -> true))).as("a full line").isFalse();
        assertThat(Duration.ofNanos(System.nanoTime() - start)).isLessThan(Duration.ofSeconds(5));
        turns.leave();
        assertThat(List.of(a.get(5, TimeUnit.SECONDS), b.get(5, TimeUnit.SECONDS), c.get(5, TimeUnit.SECONDS))).containsOnly(true);

        EvaluationTurns brief = new EvaluationTurns(3, Duration.ofMillis(300));
        assertThat(brief.tryEnter()).isTrue();
        start = System.nanoTime();
        assertThat(brief.enter(new Asker("a", () -> true))).isFalse();
        assertThat(Duration.ofNanos(System.nanoTime() - start)).isBetween(Duration.ofMillis(300), Duration.ofSeconds(5));
        assertThat(brief.waiting()).isZero();
        brief.leave();
        assertThat(free(brief)).isTrue();

        EvaluationTurns none = new EvaluationTurns(0, Duration.ofSeconds(20));
        assertThat(none.tryEnter()).isTrue();
        assertThat(none.enter(new Asker("a", () -> true))).isFalse();
    }

    @Test
    @DisplayName("While a question of an account runs, one more of it waits, behind those who came before")
    void theOneWhoRunsCanWait() throws Exception {
        List<String> order = Collections.synchronizedList(new ArrayList<>());
        assertThat(turns.enter(new Asker("a", () -> true))).isTrue();
        CompletableFuture<Boolean> b = ask(turns, new Asker("b", () -> true), () -> order.add("b"));
        waitFor(turns, 1);
        CompletableFuture<Boolean> a = ask(turns, new Asker("a", () -> true), () -> order.add("a"));
        waitFor(turns, 2);
        turns.leave();
        assertThat(b.get(5, TimeUnit.SECONDS) && a.get(5, TimeUnit.SECONDS)).isTrue();
        assertThat(order).containsExactly("b", "a");
    }

    @Test
    @DisplayName("Whoever is gone leaves the line without taking the place; at its turn the next one gets it")
    void whoeverIsGone() throws Exception {
        assertThat(turns.tryEnter()).isTrue();
        AtomicBoolean here = new AtomicBoolean(true);
        CompletableFuture<Boolean> gone = ask(turns, new Asker("a", here::get), () -> { });
        waitFor(turns, 1);
        here.set(false);
        assertThat(gone.get(5, TimeUnit.SECONDS)).isFalse();
        assertThat(turns.waiting()).isZero();

        // Gone at the very moment of its turn: found by the look that follows it.
        AtomicInteger looks = new AtomicInteger();
        CompletableFuture<Boolean> late = ask(turns, new Asker("a", () -> looks.incrementAndGet() == 1), () -> { });
        waitFor(turns, 1);
        CompletableFuture<Boolean> next = ask(turns, new Asker("b", () -> true), () -> { });
        waitFor(turns, 2);
        turns.leave();
        assertThat(late.get(5, TimeUnit.SECONDS)).isFalse();
        assertThat(next.get(5, TimeUnit.SECONDS)).isTrue();
        assertThat(free(turns)).isTrue();
    }

    @Test
    @DisplayName("An interruption, a failure and the end of the core leave the line and never keep the place")
    void failures() throws Exception {
        assertThat(turns.tryEnter()).isTrue();
        AtomicBoolean interrupted = new AtomicBoolean();
        Thread t = start(() -> {
            assertThat(turns.enter(new Asker("a", () -> true))).isFalse();
            interrupted.set(Thread.currentThread().isInterrupted());
        });
        waitFor(turns, 1);
        t.interrupt();
        t.join(5_000);
        assertThat(interrupted).as("the interruption is passed on").isTrue();
        assertThat(turns.waiting()).isZero();

        assertThatThrownBy(() -> turns.enter(new Asker("a", () -> {
            throw new IllegalStateException("broken");
        }))).hasMessage("broken");
        assertThat(turns.waiting()).isZero();

        CompletableFuture<Boolean> a = ask(turns, new Asker("a", () -> true), () -> { });
        CompletableFuture<Boolean> b = ask(turns, new Asker("b", () -> true), () -> { });
        waitFor(turns, 2);
        turns.close();
        assertThat(a.get(5, TimeUnit.SECONDS) || b.get(5, TimeUnit.SECONDS)).isFalse();
        long start = System.nanoTime();
        assertThat(turns.enter(new Asker("c", () -> true))).as("nor does anybody wait later").isFalse();
        assertThat(Duration.ofNanos(System.nanoTime() - start)).isLessThan(Duration.ofSeconds(5));
        turns.leave();
        assertThat(free(turns)).isTrue();
    }

    @Test
    @DisplayName("Many at once, some gone, some interrupted, some too late: one at a time, and the place is free at the end")
    void manyAtOnce() throws Exception {
        EvaluationTurns busy = new EvaluationTurns(6, Duration.ofMillis(100));
        AtomicInteger inside = new AtomicInteger();
        AtomicInteger most = new AtomicInteger();
        AtomicInteger served = new AtomicInteger();
        List<Thread> all = new ArrayList<>();
        for (int i = 0; i < 12; i++) {
            String who = "account-" + i % 9;
            Random random = new Random(i);
            all.add(start(() -> {
                for (int n = 0; n < 200; n++) {
                    boolean leaves = random.nextInt(4) == 0;
                    AtomicInteger looks = new AtomicInteger();
                    if (busy.enter(new Asker(who, () -> !leaves || looks.incrementAndGet() < 2))) {
                        most.accumulateAndGet(inside.incrementAndGet(), Math::max);
                        served.incrementAndGet();
                        if (random.nextInt(5) == 0) {
                            pause(random.nextInt(40));
                        }
                        inside.decrementAndGet();
                        busy.leave();
                    }
                    Thread.interrupted();
                }
            }));
        }
        Random random = new Random(99);
        while (all.stream().anyMatch(Thread::isAlive)) {
            all.get(random.nextInt(all.size())).interrupt();
            Thread.sleep(3);
        }
        assertThat(most).hasValue(1);
        assertThat(served.get()).isGreaterThan(200);
        assertThat(busy.waiting()).isZero();
        assertThat(free(busy)).isTrue();
    }

    @Test
    @DisplayName("The settings have limits")
    void settings() {
        assertThat(new AccessApiProperties(null, null)).isEqualTo(new AccessApiProperties(8, Duration.ofSeconds(30)));
        assertThatThrownBy(() -> new AccessApiProperties(-1, null)).hasMessageContaining("max-waiting");
        assertThatThrownBy(() -> new AccessApiProperties(51, null)).hasMessageContaining("max-waiting");
        assertThatThrownBy(() -> new AccessApiProperties(null, Duration.ofMillis(99))).hasMessageContaining("max-wait");
        assertThatThrownBy(() -> new AccessApiProperties(null, Duration.ofSeconds(61))).hasMessageContaining("max-wait");
    }

    private CompletableFuture<Boolean> ask(EvaluationTurns where, Asker asker, Runnable work) {
        CompletableFuture<Boolean> out = new CompletableFuture<>();
        start(() -> {
            try {
                boolean entered = where.enter(asker);
                if (entered) {
                    work.run();
                    where.leave();
                }
                out.complete(entered);
            } catch (Throwable e) {
                out.completeExceptionally(e);
            }
        });
        return out;
    }

    private Thread start(Runnable work) {
        Thread t = Thread.ofPlatform().daemon().start(work);
        threads.add(t);
        return t;
    }

    private static boolean free(EvaluationTurns where) {
        boolean free = where.tryEnter();
        if (free) {
            where.leave();
        }
        return free;
    }

    private static void waitFor(EvaluationTurns where, int waiting) {
        long end = System.nanoTime() + TimeUnit.SECONDS.toNanos(10);
        while (where.waiting() != waiting) {
            assertThat(System.nanoTime()).as("waiting: " + where.waiting() + ", expected " + waiting).isLessThan(end);
            pause(2);
        }
    }

    private static void pause(int millis) {
        try {
            Thread.sleep(millis);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }
}
