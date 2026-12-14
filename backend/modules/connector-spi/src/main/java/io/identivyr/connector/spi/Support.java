package io.identivyr.connector.spi;

/** How far a connector supports a {@link Capability}. */
public sealed interface Support {

    /** True for full or partial support: the capability may be used, within its declared limits. */
    boolean usable();

    record Supported(String description) implements Support {
        public Supported {
            Declarations.text(description, "description");
        }

        @Override
        public boolean usable() {
            return true;
        }
    }

    record Partial(String limits) implements Support {
        public Partial {
            Declarations.text(limits, "limits");
        }

        @Override
        public boolean usable() {
            return true;
        }
    }

    record Unsupported(String reason) implements Support {
        public Unsupported {
            Declarations.text(reason, "reason");
        }

        @Override
        public boolean usable() {
            return false;
        }
    }

    static Support supported(String description) {
        return new Supported(description);
    }

    static Support partial(String limits) {
        return new Partial(limits);
    }

    static Support unsupported(String reason) {
        return new Unsupported(reason);
    }
}
