package io.identivyr.platform.security;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.nimbusds.jose.KeySourceException;
import com.nimbusds.jose.RemoteKeySourceException;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKMatcher;
import com.nimbusds.jose.jwk.JWKSelector;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import java.net.URI;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;
import org.springframework.http.client.ClientHttpRequestFactory;
import org.springframework.mock.http.client.MockClientHttpRequest;
import org.springframework.mock.http.client.MockClientHttpResponse;
import org.springframework.web.client.RestTemplate;

class SigningKeysTest {

    private final AtomicLong clock = new AtomicLong(-1);
    private final AtomicInteger reads = new AtomicInteger();
    private volatile String document = set("one");
    private volatile CountDownLatch hold = new CountDownLatch(0);

    private final ClientHttpRequestFactory provider = (uri, method) -> {
        var request = new MockClientHttpRequest(method, uri);
        reads.incrementAndGet();
        try {
            hold.await(20, TimeUnit.SECONDS);
        } catch (InterruptedException e) {
            throw new java.io.IOException(e);
        }
        if (document == null) {
            throw new java.io.IOException("stopped");
        }
        var response = new MockClientHttpResponse(document.getBytes(), HttpStatus.OK);
        response.getHeaders().set("Content-Type", "application/json");
        request.setResponse(response);
        return request;
    };
    private final SigningKeys keys = new SigningKeys(URI.create("https://localhost/keys"), new RestTemplate(provider), clock::get);

    private static String set(String... names) {
        try {
            List<JWK> all = new ArrayList<>();
            for (String name : names) {
                all.add(new RSAKeyGenerator(2048).keyID(name).generate().toPublicJWK());
            }
            return new JWKSet(all).toString();
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private int number(String name) throws KeySourceException {
        return keys.get(new JWKSelector(new JWKMatcher.Builder().keyID(name).build()), null).size();
    }

    private void after(Duration time) {
        clock.addAndGet(time.toNanos());
    }

    @Test
    void aKeyThatIsHereIsNotReadAgainUntilItIsOld() throws Exception {
        assertThat(number("one")).isOne();
        after(SigningKeys.KEPT.minusNanos(1));
        assertThat(number("one")).isOne();
        assertThat(reads).hasValue(1);
        document = set("two");
        after(Duration.ofNanos(1));
        assertThat(number("one")).as("withdrawn meanwhile").isZero();
        assertThat(reads).hasValue(2);
    }

    /** Whoever invents names of keys makes it read twice in ten seconds, and takes nothing from the keys that are here. */
    @Test
    void inventedNamesAreReadForTwiceInTenSeconds() throws Exception {
        assertThat(number("one")).isOne();
        assertThat(number("invented")).isZero();
        for (int i = 0; i < 1000; i++) {
            assertThatThrownBy(() -> number("invented")).isInstanceOf(RemoteKeySourceException.class);
            assertThat(number("one")).isOne();
        }
        assertThat(reads).hasValue(2);
        after(SigningKeys.INTERVAL);
        document = set("one", "new");
        assertThat(number("new")).isOne();
        assertThat(reads).hasValue(3);
    }

    @Test
    void whenItStopsTheKeysHereStayAndItComesBackByItself() throws Exception {
        assertThat(number("one")).isOne();
        document = null;
        after(Duration.ofMinutes(4));
        assertThatThrownBy(() -> number("other")).isInstanceOf(RemoteKeySourceException.class);
        assertThat(number("one")).isOne();
        after(Duration.ofMinutes(1));
        assertThatThrownBy(() -> number("one")).isInstanceOf(RemoteKeySourceException.class);
        document = set("one");
        after(SigningKeys.INTERVAL);
        assertThat(number("one")).isOne();
    }

    @Test
    void somethingThatIsNotAListOfKeysIsNoAnswer() {
        document = "<html>";
        assertThatThrownBy(() -> number("one")).isInstanceOf(RemoteKeySourceException.class);
    }

    /** While one reads, slowly, the others wait for the same answer, but not without end: the threads are for everybody. */
    @Test
    void manyAtTheSameTimeReadOnceAndFewWait() throws Exception {
        hold = new CountDownLatch(1);
        try (var pool = Executors.newVirtualThreadPerTaskExecutor()) {
            List<CompletableFuture<Integer>> all = new ArrayList<>();
            for (int i = 0; i < 100; i++) {
                all.add(CompletableFuture.supplyAsync(() -> {
                    try {
                        return number("one");
                    } catch (KeySourceException e) {
                        return -1;
                    }
                }, pool));
            }
            long until = System.nanoTime() + 10_000_000_000L;
            while (all.stream().filter(CompletableFuture::isDone).count() < 80 && System.nanoTime() < until) {
                Thread.sleep(5);
            }
            assertThat(all.stream().filter(CompletableFuture::isDone)).as("refused at once").hasSize(80);
            hold.countDown();
            long found = 0;
            for (var one : all) {
                found += one.get() == 1 ? 1 : 0;
            }
            assertThat(found).isEqualTo(20);
        } catch (ExecutionException e) {
            throw new AssertionError(e);
        }
        assertThat(reads).hasValue(1);
    }
}
