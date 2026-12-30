package io.identivyr.testsupport.api;

import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/**
 * The class gets every field, null and alternative that the description of the API gives to these routes, errors apart (NFR-018).
 * {@link ApiWitnessExtension} fails the class when one never came: a field that the description has and the code does not is noticed
 * there. The names are those of the failure; in them {@code *} is any text, as in {@code GET /api/* 503}.
 */
@Target(ElementType.TYPE)
@Retention(RetentionPolicy.RUNTIME)
public @interface ShowsApi {

    /** As in the description, for example {@code GET /api/v1/admin/session}. */
    String[] value() default {};

    /** What does not come in this class. Another class shows it, or the test of the routes says that nobody does. */
    String[] except() default {};

    /** What this class shows besides: errors, and what comes on other routes. */
    String[] also() default {};
}
