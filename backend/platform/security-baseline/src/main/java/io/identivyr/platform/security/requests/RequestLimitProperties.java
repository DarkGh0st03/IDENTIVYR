package io.identivyr.platform.security.requests;

import java.util.function.LongSupplier;
import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * The numbers of {@link RequestLimits}, in each program's {@code application.yml}. None can be left out or turned off.
 *
 * @param stranger from one address, without a sign-in
 * @param probe from one address: the questions about the state of the program
 * @param person from one person who has signed in
 * @param notAllowed from one person, the requests that are refused because the person may not do that
 * @param strangersAtOnce being answered at the same time, for people who have not signed in, all together
 * @param personAtOnce the same, for one person
 * @param returnsAtOnce sign-ins that end at the same time
 * @param connections open at the same time from one address
 */
@ConfigurationProperties("identivyr.requests.limits")
record RequestLimitProperties(Rate stranger, Rate probe, Rate person, Rate notAllowed, int strangersAtOnce, int personAtOnce,
        int returnsAtOnce, int connections) {

    record Rate(double perMinute, int atOnce) {

        Rate {
            if (!(perMinute > 0 && perMinute <= 60_000) || atOnce < 1 || atOnce > 10_000) {
                throw new IllegalArgumentException("identivyr.requests.limits: per-minute must be more than 0 and at most 60000, at-once from 1 to 10000");
            }
        }

        Allowances allowances(LongSupplier nanos) {
            return new Allowances(perMinute / 60, atOnce, Allowances.MAX_KEYS, nanos);
        }
    }

    /** The threads of the server (server.tomcat.threads.max). */
    private static final int THREADS = 200;

    RequestLimitProperties {
        if (stranger == null || probe == null || person == null || notAllowed == null) {
            throw new IllegalArgumentException("identivyr.requests.limits: a rate is missing");
        }
        within("strangers-at-once", strangersAtOnce, THREADS / 2);
        within("person-at-once", personAtOnce, THREADS / 2);
        within("returns-at-once", returnsAtOnce, THREADS / 4);
        within("connections", connections, 4096);
    }

    private static void within(String name, int value, int most) {
        if (value < 1 || value > most) {
            throw new IllegalArgumentException("identivyr.requests.limits." + name + " must be from 1 to " + most);
        }
    }
}
