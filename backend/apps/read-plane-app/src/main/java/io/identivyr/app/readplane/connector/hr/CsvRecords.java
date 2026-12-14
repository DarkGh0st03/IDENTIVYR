package io.identivyr.app.readplane.connector.hr;

import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

/**
 * Strict reader for the HR export's CSV files (RFC 4180 subset): UTF-8, one record per line (LF or
 * CRLF), fields separated by commas, optionally enclosed in double quotes with doubled quotes inside.
 * Line breaks inside fields are not supported: such a record is malformed. A malformed record is
 * reported by line number, never by content.
 */
final class CsvRecords {

    /** One line of the file: its 1-based line number and either its fields or nothing if malformed. */
    record Line(int number, Optional<List<String>> fields) {
    }

    private CsvRecords() {
    }

    /** Decodes strictly as UTF-8; returns empty if the bytes are not valid UTF-8. */
    static Optional<String> utf8(byte[] bytes) {
        try {
            return Optional.of(StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(bytes)).toString());
        } catch (CharacterCodingException e) {
            return Optional.empty();
        }
    }

    /** Splits text into lines (a final line break is optional) and parses each; empty lines are skipped. */
    static List<Line> parse(String text) {
        List<Line> lines = new ArrayList<>();
        int number = 0;
        int start = 0;
        if (text.startsWith("﻿")) {
            start = 1;
        }
        while (start < text.length()) {
            int end = text.indexOf('\n', start);
            if (end < 0) {
                end = text.length();
            }
            String line = text.substring(start, end);
            if (line.endsWith("\r")) {
                line = line.substring(0, line.length() - 1);
            }
            number++;
            if (!line.isEmpty()) {
                lines.add(new Line(number, fields(line)));
            }
            start = end + 1;
        }
        return lines;
    }

    private static Optional<List<String>> fields(String line) {
        List<String> fields = new ArrayList<>();
        StringBuilder field = new StringBuilder();
        int i = 0;
        while (true) {
            if (i < line.length() && line.charAt(i) == '"') {
                i++;
                while (true) {
                    if (i >= line.length()) {
                        return Optional.empty(); // unterminated quoted field
                    }
                    char c = line.charAt(i);
                    if (c == '"') {
                        if (i + 1 < line.length() && line.charAt(i + 1) == '"') {
                            field.append('"');
                            i += 2;
                        } else {
                            i++;
                            break;
                        }
                    } else {
                        field.append(c);
                        i++;
                    }
                }
                if (i < line.length() && line.charAt(i) != ',') {
                    return Optional.empty(); // text after a closing quote
                }
            } else {
                while (i < line.length() && line.charAt(i) != ',') {
                    char c = line.charAt(i);
                    if (c == '"' || c == '\r') {
                        return Optional.empty(); // stray quote or carriage return in an unquoted field
                    }
                    field.append(c);
                    i++;
                }
            }
            fields.add(field.toString());
            field.setLength(0);
            if (i >= line.length()) {
                return Optional.of(fields);
            }
            i++; // skip the comma; a trailing comma yields a final empty field
            if (i == line.length()) {
                fields.add("");
                return Optional.of(fields);
            }
        }
    }
}
