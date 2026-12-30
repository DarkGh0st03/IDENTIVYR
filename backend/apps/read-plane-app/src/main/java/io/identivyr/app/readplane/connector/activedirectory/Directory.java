package io.identivyr.app.readplane.connector.activedirectory;

import io.identivyr.app.readplane.connector.Attempts;
import io.identivyr.observation.ErrorClass;
import java.util.Collection;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;

/**
 * The read-only LDAP operations the Active Directory connector needs (M1.3, ADR-040 §4): base-scope
 * reads and paged subtree searches over one connection to one domain controller. There is no write
 * operation in this interface.
 */
public interface Directory extends AutoCloseable {

    /**
     * Opens one connection to the configured domain controller, bound as the discovery identity. The bind and every read
     * that the domain controller refuses because it is busy or unavailable are asked again, as {@code attempts} allows.
     */
    @FunctionalInterface
    interface Factory {
        Directory open(Attempts attempts) throws DirectoryException;
    }

    /** Receives the entries of a search, one at a time. */
    @FunctionalInterface
    interface EntryHandler {
        void entry(Entry entry) throws DirectoryException;
    }

    /**
     * One entry: its DN as the directory returned it and its attributes, keyed by lower-case
     * attribute description (a ranged attribute keeps its range option, for example
     * {@code member;range=0-999}). Values are {@code String}, or {@code byte[]} for binary attributes.
     */
    record Entry(String dn, Map<String, List<Object>> attributes) {

        public Entry {
            attributes = Map.copyOf(attributes);
        }

        public List<Object> values(String name) {
            return attributes.getOrDefault(name.toLowerCase(Locale.ROOT), List.of());
        }

        public Optional<String> text(String name) {
            List<Object> v = values(name);
            return v.isEmpty() || !(v.get(0) instanceof String s) ? Optional.empty() : Optional.of(s);
        }

        /** The same entry without one attribute. */
        public Entry without(String name) {
            Map<String, List<Object>> rest = new HashMap<>(attributes);
            rest.remove(name.toLowerCase(Locale.ROOT));
            return new Entry(dn, rest);
        }

        public Optional<byte[]> binary(String name) {
            List<Object> v = values(name);
            return v.isEmpty() || !(v.get(0) instanceof byte[] b) ? Optional.empty() : Optional.of(b);
        }
    }

    /** One base-scope read; empty if the entry does not exist. */
    Optional<Entry> read(String dn, Collection<String> attributes) throws DirectoryException;

    /**
     * A paged subtree search below {@code base}; every entry is handed to {@code each}. A referral
     * fails it. If {@code nTSecurityDescriptor} is asked for, only its owner and discretionary list are: the
     * audit list needs a privilege, and asking for it would hide the whole descriptor.
     */
    void search(String base, String filter, Collection<String> attributes, int pageSize, EntryHandler each)
            throws DirectoryException;

    /**
     * A subtree search of the domain's own naming context, for one lookup (the discovery identity itself):
     * the continuation references a domain controller returns for the other naming contexts below the
     * domain (its DNS application partitions) are skipped, not followed.
     */
    void searchDomain(String namingContext, String filter, Collection<String> attributes, EntryHandler each)
            throws DirectoryException;

    @Override
    void close();

    /** A classified directory failure; never the server's diagnostic text (it may quote values). */
    final class DirectoryException extends Exception {

        private static final long serialVersionUID = 1L;
        private final ErrorClass errorClass;
        private final String code;

        public DirectoryException(ErrorClass errorClass, String code) {
            super(code);
            this.errorClass = errorClass;
            this.code = code;
        }

        public ErrorClass errorClass() {
            return errorClass;
        }

        public String code() {
            return code;
        }
    }
}
