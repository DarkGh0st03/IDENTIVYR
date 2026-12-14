package io.identivyr.access.fixture;

import org.springframework.util.StringUtils;

/** Test fixture: a domain class that illegally depends on a framework. */
public final class AccessUsingSpring {

    public boolean illegal(String value) {
        return StringUtils.hasText(value);
    }
}
