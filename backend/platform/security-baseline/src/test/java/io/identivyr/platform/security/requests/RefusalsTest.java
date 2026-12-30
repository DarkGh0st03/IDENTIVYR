package io.identivyr.platform.security.requests;

import static org.assertj.core.api.Assertions.assertThat;

import io.identivyr.platform.security.metrics.Metrics;
import io.identivyr.platform.security.requests.Refusals.Reason;
import java.util.concurrent.atomic.AtomicLong;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;

@ExtendWith(OutputCaptureExtension.class)
class RefusalsTest {

    @Test
    void oneLineAMinuteWithAllTheNumbers(CapturedOutput output) {
        AtomicLong clock = new AtomicLong();
        Refusals refusals = new Refusals(new Metrics(), clock::get);
        for (int i = 0; i < 500; i++) {
            refusals.add(Reason.ADDRESS);
        }
        refusals.add(Reason.NOT_ALLOWED);
        assertThat(output.getOut().lines().filter(l -> l.contains("Requests refused"))).hasSize(1).first().asString().endsWith("address 1");
        clock.set(60_000_000_000L);
        refusals.add(Reason.ADDRESS);
        assertThat(output.getOut().lines().filter(l -> l.contains("Requests refused"))).hasSize(2).last().asString().endsWith("address 500, not-allowed 1");
    }
}
