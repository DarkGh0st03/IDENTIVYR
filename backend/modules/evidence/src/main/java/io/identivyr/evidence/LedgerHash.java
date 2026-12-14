package io.identivyr.evidence;

import java.security.MessageDigest;
import java.util.Arrays;
import java.util.HexFormat;

/** A SHA-256 value of the ledger: 32 bytes, shown as 64 lower-case hexadecimal characters. */
public final class LedgerHash {

    public static final int LENGTH = 32;

    /** The previous hash of the first event: 32 zero bytes. */
    public static final LedgerHash GENESIS = new LedgerHash(new byte[LENGTH]);

    private static final HexFormat HEX = HexFormat.of();

    private final byte[] bytes;

    private LedgerHash(byte[] bytes) {
        this.bytes = bytes;
    }

    public static LedgerHash of(byte[] bytes) {
        if (bytes == null || bytes.length != LENGTH) {
            throw new IllegalArgumentException("a ledger hash has exactly " + LENGTH + " bytes");
        }
        return new LedgerHash(bytes.clone());
    }

    public static LedgerHash ofHex(String hex) {
        if (hex == null || hex.length() != 2 * LENGTH || !hex.chars().allMatch(c -> (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) {
            throw new IllegalArgumentException("a ledger hash is 64 lower-case hexadecimal characters");
        }
        return new LedgerHash(HEX.parseHex(hex));
    }

    public byte[] toBytes() {
        return bytes.clone();
    }

    public String hex() {
        return HEX.formatHex(bytes);
    }

    @Override
    public boolean equals(Object other) {
        // Constant time: hashes are not secrets, but there is no reason to leak timing either.
        return other instanceof LedgerHash h && MessageDigest.isEqual(bytes, h.bytes);
    }

    @Override
    public int hashCode() {
        return Arrays.hashCode(bytes);
    }

    @Override
    public String toString() {
        return hex();
    }
}
