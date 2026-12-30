package io.identivyr.app.readplane.connector.keycloak;

import static org.assertj.core.api.Assertions.assertThat;

import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/** Only the named fields of an answer become values. */
class ShapeTest {

    private static byte[] json(String text) {
        return text.replace('\'', '"').getBytes(StandardCharsets.UTF_8);
    }

    @Test
    @DisplayName("Fields that share a path are all kept, at any depth, under any name where a star says so")
    void depth() {
        Shape shape = Shape.of("a.*.b.id", "a.*.b.name", "a.*.b.in", "n");
        var read = shape.object(json("{'a':{'x':{'b':[{'id':'1','name':'one','in':'c','more':'no'}]},'y':{'b':[]}},'n':7}")).orElseThrow();
        assertThat(read.text("n")).contains("7");
        assertThat(read.object("a").values().keySet()).containsExactly("x", "y");
        assertThat(read.object("a").object("x").objects("b")).singleElement()
                .satisfies(o -> assertThat(o.values()).isEqualTo(Map.of("id", "1", "name", "one", "in", "c")));
    }

    @Test
    @DisplayName("Everything else is skipped, whatever it holds: text, objects, lists, and a wanted name in another place")
    void skipped() {
        var read = Shape.of("id", "access.manage").list(json("[{'secret':'idvmarker','attributes':{'id':'idvmarker','access':{'manage':'idvmarker'}},"
                + "'list':[{'id':'idvmarker'},['idvmarker']],'id':'1','access':{'manage':false,'view':'idvmarker'}}]")).orElseThrow();
        assertThat(read).hasSize(1);
        assertThat(read.toString()).doesNotContain("idvmarker");
        assertThat(read.getFirst().object("access").text("manage")).contains("false");
    }

    @Test
    @DisplayName("A field that should be text and is not gives no value")
    void otherKinds() {
        var read = Shape.of("a", "b", "c", "d").object(json("{'a':{'x':1},'b':null,'c':['', 'v'],'d':true}")).orElseThrow();
        assertThat(read.text("a")).isEmpty();
        assertThat(read.text("b")).isEmpty();
        assertThat(read.text("c")).isEmpty();
        assertThat(read.first("c")).isEmpty();
        assertThat(read.isTrue("d")).isTrue();
        assertThat(read.objects("c")).isEmpty();
        assertThat(Shape.of("c").object(json("{'c':['v','w']}")).orElseThrow().first("c")).contains("v");
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "{}", "[", "[{'id':'1'}", "[{'id':'1'}] x", "['a']", "[{'id':'1'},'a']", "<html>", "null"})
    @DisplayName("An answer that is not wholly a list of objects is no list: never the part of it that could be read")
    void notAList(String text) {
        assertThat(Shape.of("id").list(json(text))).isEmpty();
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "[]", "{", "{'id':'1'", "{'id':'1'} {}", "7"})
    @DisplayName("Nor is it an object")
    void notAnObject(String text) {
        assertThat(Shape.of("id").object(json(text))).isEmpty();
    }

    @Test
    void emptyList() {
        assertThat(Shape.of("id").list(json("[]"))).contains(List.of());
    }
}
