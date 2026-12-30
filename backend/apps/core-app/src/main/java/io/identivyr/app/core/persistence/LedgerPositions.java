package io.identivyr.app.core.persistence;

import io.identivyr.evidence.LedgerHash;
import java.io.BufferedReader;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Collections;
import java.util.SortedMap;
import java.util.TreeMap;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * The positions of the core's ledger that the Approval Authority keeps, as its {@code core-positions} command writes them
 * (ADR-062): a first line with the name of the format, a line for each position with the hash of its event, in order, and a
 * last line with their number. Without that line, or with anything else in it, it is not a list: a part would compare well.
 */
record LedgerPositions(SortedMap<Long, LedgerHash> positions) {

    static final String FORMAT = "identivyr-core-positions/1";
    static final int MAX = 1_000_000;
    private static final Pattern POSITION = Pattern.compile("([1-9][0-9]{0,15}) ([0-9a-f]{64})");

    /** The message names a line and never repeats it. */
    static final class InvalidException extends IOException {
        private static final long serialVersionUID = 1L;

        InvalidException(String message) {
            super(message);
        }
    }

    LedgerPositions {
        positions = Collections.unmodifiableSortedMap(positions);
    }

    static LedgerPositions read(Path file) throws IOException {
        TreeMap<Long, LedgerHash> positions = new TreeMap<>();
        try (BufferedReader lines = Files.newBufferedReader(file, StandardCharsets.UTF_8)) {
            if (!FORMAT.equals(lines.readLine())) {
                throw new InvalidException("the file is not an " + FORMAT + " list");
            }
            for (String line = lines.readLine(); line != null; line = lines.readLine()) {
                if (line.equals("end " + positions.size())) {
                    if (lines.readLine() != null) {
                        throw new InvalidException("something follows the end of the list");
                    }
                    return new LedgerPositions(positions);
                }
                Matcher m = POSITION.matcher(line);
                if (!m.matches() || !positions.isEmpty() && Long.parseLong(m.group(1)) <= positions.lastKey()) {
                    throw new InvalidException("line " + (positions.size() + 2) + " is not the next position");
                }
                if (positions.size() == MAX) {
                    throw new InvalidException("more than " + MAX + " positions");
                }
                positions.put(Long.valueOf(m.group(1)), LedgerHash.ofHex(m.group(2)));
            }
        }
        throw new InvalidException("the list has no end");
    }

    boolean isEmpty() {
        return positions.isEmpty();
    }
}
