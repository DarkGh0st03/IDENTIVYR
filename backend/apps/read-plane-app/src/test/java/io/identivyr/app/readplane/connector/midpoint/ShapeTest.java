package io.identivyr.app.readplane.connector.midpoint;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/** What an answer of midPoint may hold, field by field. */
class ShapeTest {

    private static final Shape SHAPE = Shape.of("name", "ref.oid", "?noted", "-skipped");

    @ParameterizedTest
    @ValueSource(strings = {"{'name':{'orig':'a'}}", "{'name':['a',{'orig':'b'}]}", "{'name':[['a']]}", "{'ref':'a'}", "{'ref':null}",
            "{'ref':[{'oid':'a'},'b']}"})
    @DisplayName("Text where an object was expected, or the reverse, is refused")
    void otherForm(String body) {
        assertThatThrownBy(() -> SHAPE.read(bytes(body))).isInstanceOf(Shape.UnexpectedFieldException.class);
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "null", "[]", "[{'name':'a'}]", "'a'", "{'name':'a'", "{'name':'a'} {}"})
    @DisplayName("An answer that is not one whole object is none")
    void notOneObject(String body) throws Exception {
        assertThat(SHAPE.read(bytes(body))).isEmpty();
    }

    @Test
    @DisplayName("Of several values none is the only one; an empty field and one without a value have none")
    void onlyValue() throws Exception {
        Shape.Selected several = SHAPE.read(bytes("{'name':['a','b'],'ref':[{'oid':'a'},{'oid':'b'}]}")).orElseThrow();

        assertThat(several.text("name")).isEmpty();
        assertThat(several.texts("name")).containsExactly("a", "b");
        assertThat(several.object("ref").has("oid")).isFalse();
        assertThat(several.objects("ref")).hasSize(2);
        assertThat(SHAPE.read(bytes("{'name':''}")).orElseThrow().text("name")).isEmpty();
        assertThat(SHAPE.read(bytes("{'name':null}")).orElseThrow().text("name")).isEmpty();
    }

    @Test
    @DisplayName("A name that has translations is an object: what it says without them is taken, and a wrong one is refused")
    void translatedName() throws Exception {
        Shape named = Shape.of("~name");
        for (String name : new String[] {"'a'", "{'@ns':'t','orig':'a','norm':'a','lang':{'it':'b'}}", "{'orig':'a','translation':{'key':'k','fallback':'b'}}",
                "[{'orig':'a','norm':'a','lang':{'it':'b'}}]"}) {
            assertThat(named.read(bytes("{'name':" + name + "}")).orElseThrow().text("name")).as(name).contains("a");
        }
        for (String name : new String[] {"{}", "{'norm':'a'}", "{'orig':''}", "{'orig':['a','b']}", "{'orig':{'orig':'a'}}", "{'orig':'a','more':'b'}", "[['a']]"}) {
            assertThatThrownBy(() -> named.read(bytes("{'name':" + name + "}"))).as(name).isInstanceOf(Shape.UnexpectedFieldException.class);
        }
    }

    @Test
    @DisplayName("Of a field that is only noted nothing is kept but that it is there")
    void onlyNoted() throws Exception {
        for (String value : new String[] {"'secret'", "['secret']", "{'a':'secret'}", "null"}) {
            assertThat(SHAPE.read(bytes("{'noted':" + value + ",'skipped':'secret'}")).orElseThrow().values()).as(value).isEqualTo(Map.of("noted",
                    List.of(Shape.PRESENT)));
        }
    }

    private static byte[] bytes(String body) {
        return body.replace('\'', '"').getBytes(StandardCharsets.UTF_8);
    }
}
