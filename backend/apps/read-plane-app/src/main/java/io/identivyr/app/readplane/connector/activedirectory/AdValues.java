package io.identivyr.app.readplane.connector.activedirectory;

import java.util.Locale;
import java.util.Optional;

/** Decoding of Active Directory binary values and flags (MS-DTYP, MS-ADTS); no I/O. */
final class AdValues {

    private AdValues() {
    }

    /** The string form of an {@code objectGUID} (first three fields little-endian), lower case. */
    static String guid(byte[] b) {
        if (b.length != 16) {
            throw new IllegalArgumentException("a GUID has 16 bytes");
        }
        int[] order = {3, 2, 1, 0, -1, 5, 4, -1, 7, 6, -1, 8, 9, -1, 10, 11, 12, 13, 14, 15};
        StringBuilder s = new StringBuilder(36);
        for (int i : order) {
            if (i < 0) {
                s.append('-');
            } else {
                s.append(String.format(Locale.ROOT, "%02x", b[i] & 0xff));
            }
        }
        return s.toString();
    }

    /** The string form of a binary security identifier, {@code S-1-5-21-...}. */
    static String sid(byte[] b) {
        if (b.length < 8 || b[0] != 1 || b.length != 8 + 4 * (b[1] & 0xff)) {
            throw new IllegalArgumentException("not a security identifier");
        }
        long authority = 0;
        for (int i = 2; i < 8; i++) {
            authority = (authority << 8) | (b[i] & 0xff);
        }
        StringBuilder s = new StringBuilder("S-1-").append(authority);
        for (int k = 0; k < (b[1] & 0xff); k++) {
            int o = 8 + 4 * k;
            long sub = (b[o] & 0xffL) | (b[o + 1] & 0xffL) << 8 | (b[o + 2] & 0xffL) << 16 | (b[o + 3] & 0xffL) << 24;
            s.append('-').append(sub);
        }
        return s.toString();
    }

    /** A decimal integer attribute (AD writes {@code groupType} as a signed 32-bit value), as unsigned 32 bits. */
    static Optional<Long> number(String value) {
        try {
            return Optional.of(Long.parseLong(value.strip()) & 0xffffffffL);
        } catch (NumberFormatException e) {
            return Optional.empty();
        }
    }

    /** The "never" sentinel of a 64-bit FILETIME attribute ({@code accountExpires}, computed password expiry). */
    static final long FILETIME_NEVER = 0x7FFFFFFFFFFFFFFFL;
    private static final long FILETIME_EPOCH_OFFSET_SECONDS = 11644473600L;

    /** A 64-bit decimal attribute as a signed long ({@code pwdLastSet}, {@code accountExpires} are signed FILETIMEs). */
    static Optional<Long> signedNumber(String value) {
        try {
            return Optional.of(Long.parseLong(value.strip()));
        } catch (NumberFormatException e) {
            return Optional.empty();
        }
    }

    /**
     * A Windows FILETIME (100-ns ticks since 1601-01-01) as an ISO-8601 instant, or empty for a value that is not a real
     * time (zero, negative, or the "never" sentinel): the caller decides what those mean, this never guesses a date.
     */
    static Optional<String> fileTimeIso(long ticks) {
        if (ticks <= 0 || ticks == FILETIME_NEVER) {
            return Optional.empty();
        }
        try {
            long seconds = Math.floorDiv(ticks, 10_000_000L) - FILETIME_EPOCH_OFFSET_SECONDS;
            long nanos = Math.floorMod(ticks, 10_000_000L) * 100L;
            return Optional.of(java.time.Instant.ofEpochSecond(seconds, nanos).toString());
        } catch (RuntimeException e) {
            return Optional.empty();
        }
    }

    /** The scope of a group from its {@code groupType}. */
    static String groupScope(long groupType) {
        if ((groupType & 0x2) != 0) {
            return "global";
        }
        if ((groupType & 0x4) != 0) {
            return "domain-local";
        }
        if ((groupType & 0x8) != 0) {
            return "universal";
        }
        return "unknown";
    }

    /** Escapes a value for an LDAP search filter (RFC 4515). */
    static String escapeFilter(String value) {
        StringBuilder s = new StringBuilder(value.length());
        for (char c : value.toCharArray()) {
            switch (c) {
                case '\\' -> s.append("\\5c");
                case '*' -> s.append("\\2a");
                case '(' -> s.append("\\28");
                case ')' -> s.append("\\29");
                case '\0' -> s.append("\\00");
                default -> s.append(c);
            }
        }
        return s.toString();
    }
}
