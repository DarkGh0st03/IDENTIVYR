package io.identivyr.model.fixture;

import io.identivyr.app.executor.ExecutorApplication;

/** Test fixture: a domain class that illegally references the executor runtime. */
public final class ModelReferencingExecutor {

    public Class<?> illegal() {
        return ExecutorApplication.class;
    }
}
