package io.identivyr.app.core.governance;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalStateException;

import io.identivyr.access.ItemTypes;
import io.identivyr.app.core.access.SourceLoader.SourceFacts;
import io.identivyr.observation.projection.CurrentStateProjection.ObjectKey;
import io.identivyr.observation.projection.Projection.Applicability;
import io.identivyr.observation.projection.Projection.EvaluationContext;
import io.identivyr.observation.projection.Projection.ObjectState;
import io.identivyr.observation.projection.Projection.SourceState;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

@DisplayName("A closed session, read again")
class LoadedSessionTest {

    private static final SourceState STATE = new SourceState("ad", true, null, "active-directory", List.of(), null, null, null, null, null, null,
            null, List.of(), 0, false, null, List.of(), null, List.of(), null, null, List.of(), "epoch");

    private static ObjectState object(String type, String id) {
        return new ObjectState("ad", type, id, "dc=x", Applicability.CONTEMPORARY, List.of(), "PRESENT", null, null, null, null, null, null, null);
    }

    private final LoadedSession session = new LoadedSession(new EvaluationContext(Instant.EPOCH, "cfg", Map.of("ad", "epoch")), List.of(STATE),
            Map.of("ad", new SourceFacts(STATE, List.of(object("ad.group", "1"), object("ad.user", "1"), object("ad.user", "2"), object("ad.user", "3"),
                    object("ad.z", "1")), List.of(), List.of(), Optional.empty(), Optional.empty())));

    private List<String> page(String type, String id, int limit) {
        return session.objects("ad", Optional.of(new ObjectKey(type, id)), limit).stream().map(o -> o.type() + "/" + o.nativeId()).toList();
    }

    @Test
    @DisplayName("one type is read from its start, page after page, also after another one and twice")
    void aType() {
        for (int time = 0; time < 2; time++) {
            assertThat(page("ad.user", "", 2)).containsExactly("ad.user/1", "ad.user/2");
            assertThat(page("ad.user", "2", 2)).containsExactly("ad.user/3", "ad.z/1");
            assertThat(page("ad.group", "", 1)).containsExactly("ad.group/1");
        }
    }

    @Test
    @DisplayName("a type of which there is nothing gives nothing")
    void noneOfAType() {
        assertThat(page("ad.computer", "", 5)).isEmpty();
    }

    @Test
    @DisplayName("a position that is not where the last page ended is refused")
    void anotherPosition() {
        page("ad.user", "", 2);
        assertThatIllegalStateException().isThrownBy(() -> page("ad.user", "1", 2));
    }

    @Test
    @DisplayName("a source of which only some types were read is refused: the others would seem to have no items")
    void aSourceReadInPart() {
        SourceFacts part = new SourceFacts(STATE, List.of(object("ad.user", "1")), List.of(), List.of(),
                Optional.of(ItemTypes.of(Set.of("ad.user"), Set.of())), Optional.empty());
        EvaluationContext context = new EvaluationContext(Instant.EPOCH, "cfg", Map.of("ad", "epoch"));
        assertThatIllegalStateException().isThrownBy(() -> new LoadedSession(context, List.of(STATE), Map.of("ad", part)));
    }
}
