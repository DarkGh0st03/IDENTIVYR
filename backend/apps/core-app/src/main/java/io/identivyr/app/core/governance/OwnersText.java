package io.identivyr.app.core.governance;

import io.identivyr.access.EntityRef;
import io.identivyr.app.core.governance.OwnersReport.NotDeclared;
import io.identivyr.app.core.governance.OwnersReport.Report;
import io.identivyr.governance.Assessment.Outcome;
import io.identivyr.governance.OwnerRegister.Declared;
import io.identivyr.governance.OwnerRegister.Entry;
import io.identivyr.governance.OwnerRegister.SourceReading;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * The {@code owners-report} as text for a person. It says what it counts and does not list. Every value of a source or of
 * the declarations goes through {@link #safe}: a PostgreSQL role name may hold a line break, and pretend to be a row.
 */
final class OwnersText {

    private OwnersText() {
    }

    static String of(Report report) {
        StringBuilder out = new StringBuilder();
        var e = report.evaluation();
        out.append("Who is declared to answer for each identity (owners-report/1)\n");
        out.append("Evaluated at ").append(e.evaluatedAt()).append(", declarations ").append(safe(e.declarationsId())).append(" version ")
                .append(e.declarationsVersion()).append('\n');
        report.person().ifPresent(p -> out.append("Only what ").append(safe(p)).append(" is declared to answer for, and the login roles declared to be theirs\n"));
        out.append('\n');
        OwnersReport.limits(report).forEach(l -> out.append("- ").append(l).append('\n'));

        out.append("\nSOURCES\n");
        List<List<String>> sources = new ArrayList<>();
        for (SourceReading s : report.whole().sources()) {
            List<String> why = new ArrayList<>(OwnersReport.codes(s.problems()));
            s.notEvaluable().forEach((code, n) -> why.add(n + " not evaluable: " + code));
            report.inProgress().stream().filter(r -> r.source().equals(s.source())).forEach(r -> why.add("a discovery is received and not published yet"));
            sources.add(List.of(safe(s.source()), switch (s.reading()) {
                case COMPLETE -> "read completely";
                case NOT_COMPLETE -> "NOT READ COMPLETELY";
                case NEVER_READ -> "NEVER READ";
            }, String.join("; ", why.stream().map(OwnersText::visible).toList())));
        }
        for (NotDeclared s : report.notDeclared()) {
            sources.add(List.of(safe(s.source()), "NOT IN THE DECLARATIONS", "its identities are not in this register (" + safe(s.connectorType()) + ")"));
        }
        table(out, sources);

        out.append("\nALL IDENTITIES, BY TYPE AND OUTCOME\n");
        List<List<String>> counts = new ArrayList<>();
        OwnersReport.counts(report.whole().entries()).forEach((type, by) -> {
            List<String> parts = new ArrayList<>();
            by.forEach((outcome, n) -> parts.add(outcome + " " + n));
            counts.add(List.of(type, String.join(", ", parts)));
        });
        table(out, counts);

        List<Entry> listed = report.shown().entries();
        if (report.person().isEmpty()) {
            Map<String, Integer> left = new LinkedHashMap<>();
            listed.stream().map(OwnersText::onlyCounted).filter(w -> w != null).forEach(w -> left.merge(w, 1, Integer::sum));
            listed = listed.stream().filter(x -> onlyCounted(x) == null).toList();
            if (!left.isEmpty()) {
                out.append("\nCOUNTED AND NOT LISTED HERE; the JSON format lists them all\n");
                left.forEach((what, n) -> out.append("- ").append(n).append(' ').append(what).append('\n'));
            }
        }

        out.append("\nIDENTITIES: ").append(listed.size()).append('\n');
        List<List<String>> rows = new ArrayList<>();
        rows.add(List.of("SOURCE", "TYPE", "IDENTITY", "ID", "ANSWERS", "OUTCOME", "OBSERVATION", "LAST OBSERVED"));
        for (Entry x : listed) {
            rows.add(List.of(safe(x.ref().source()), x.ref().type(), identity(x.namespace(), x.name()), safe(x.ref().nativeId()),
                    answers(x.owner(), x.person()).orElse("-"), outcome(x), OwnersReport.code(x.observed().standing()),
                    x.observed().since() + " " + OwnersReport.code(x.observed().age())));
        }
        table(out, listed.isEmpty() ? List.of() : rows);

        List<Declared> without = report.shown().withoutIdentity();
        out.append("\nDECLARED, WITH NO IDENTITY ABOVE: ").append(without.size()).append('\n');
        table(out, without.stream().map(d -> List.of(safe(d.source()), d.type(), identity(d.namespace(), d.name()),
                answers(d.owner(), d.person()).orElse("a person's role"), switch (d.why()) {
                    case ACCOUNT_WITHOUT_SERVICE_INDICATION -> "the account has no service principal name, so the rule does not look at it (observation: "
                            + OwnersReport.code(d.standing().orElseThrow()) + ")";
                    case NAME_NOT_OBSERVED -> "not found; an object was observed without its name, and may be this one";
                    case SOURCE_NOT_COMPLETELY_READ -> "not found, and the source was not read completely: it may exist";
                    case NOT_IN_THE_PERIMETER_READ -> "not in the perimeter that is read";
                })).toList());
        return out.toString();
    }

    /** What the list leaves to its counts, or null for what it shows. */
    private static String onlyCounted(Entry e) {
        if (e.outcome().isEmpty()) {
            return null;
        }
        if (e.outcome().get() == Outcome.ABSENT) {
            return "no longer in the perimeter that is read (absent)";
        }
        if (has(e, "login-not-allowed")) {
            return "PostgreSQL roles that cannot log in (login-not-allowed)";
        }
        return has(e, "no-owner-required") ? "ordinary computers, for which nobody has to answer (no-owner-required)" : null;
    }

    private static boolean has(Entry e, String code) {
        return e.outcome().get() != Outcome.NOT_EVALUABLE && e.reasons().stream().anyMatch(r -> r.code().equals(code));
    }

    private static String outcome(Entry e) {
        String why = visible(String.join(", ", OwnersReport.codes(e.reasons())));
        if (e.outcome().isEmpty()) {
            return "NOT JUDGED: " + why;
        }
        return switch (e.outcome().get()) {
            case VIOLATION -> (e.person().isPresent() ? "NO SUCH PERSON NOW: " : "NO VALID OWNER: ") + e.problem().orElseThrow()
                    + e.acceptedUntil().map(t -> " (accepted until " + t + ")").orElse("");
            case NOT_EVALUABLE -> "NOT EVALUABLE: " + why;
            case ABSENT -> "ABSENT: " + why;
            case COMPLIANT, NOT_APPLICABLE -> why;
        };
    }

    /** Who answers for it, or whose it is declared to be: the two are told apart. */
    private static Optional<String> answers(Optional<EntityRef> owner, Optional<EntityRef> person) {
        return owner.map(o -> safe(o.nativeId())).or(() -> person.map(p -> safe(p.nativeId()) + " (declared personal)"));
    }

    private static String identity(String namespace, String name) {
        String shown = name.isEmpty() ? "(name not observed)" : safe(name);
        return namespace.isEmpty() ? shown : safe(namespace) + "/" + shown;
    }

    /** One value that cannot be taken for two, nor for the text around it. */
    static String safe(String value) {
        String shown = visible(value);
        return shown.equals(value) && value.matches("[^\\s\"()/]+") && !value.equals("-") ? value : '"' + shown.replace("\"", "\\\"") + '"';
    }

    /** Controls, line breaks, invisible characters and those that turn the direction of the text, as their code. */
    private static String visible(String value) {
        StringBuilder out = new StringBuilder();
        value.codePoints().forEach(c -> {
            switch (Character.getType(c)) {
                case Character.CONTROL, Character.FORMAT, Character.LINE_SEPARATOR, Character.PARAGRAPH_SEPARATOR, Character.SURROGATE,
                        Character.PRIVATE_USE, Character.UNASSIGNED -> out.append(String.format("\\u{%x}", c));
                case Character.SPACE_SEPARATOR -> out.append(c == ' ' ? " " : String.format("\\u{%x}", c));
                default -> out.append(c == '\\' ? "\\\\" : Character.toString(c));
            }
        });
        return out.toString();
    }

    private static void table(StringBuilder out, List<List<String>> rows) {
        if (rows.isEmpty()) {
            out.append("none\n");
            return;
        }
        int[] width = new int[rows.getFirst().size()];
        rows.forEach(r -> {
            for (int i = 0; i < width.length; i++) {
                // One very long value does not push every other row away.
                width[i] = Math.max(width[i], Math.min(r.get(i).length(), 48));
            }
        });
        for (List<String> r : rows) {
            StringBuilder line = new StringBuilder();
            for (int i = 0; i < width.length; i++) {
                line.append(r.get(i)).append(" ".repeat(Math.max(0, width[i] - r.get(i).length()) + 2));
            }
            out.append(line.toString().stripTrailing()).append('\n');
        }
    }
}
