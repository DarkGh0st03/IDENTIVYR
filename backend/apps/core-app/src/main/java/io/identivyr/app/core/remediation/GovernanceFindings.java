package io.identivyr.app.core.remediation;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.Optional;
import java.util.Set;
import javax.sql.DataSource;

/**
 * The findings of M3-B, read from their view (V9). Only a divergence of a RoleBinding that the last evaluation showed: one
 * that is open but could not be checked any more ({@code NOT_VERIFIABLE}) is no basis for a change, and one that a person
 * accepted needs none. A binding that only lacks approved subjects gives nothing that it should not: deleting it would take
 * away an approved access, so it is not one of these.
 */
public final class GovernanceFindings implements RemediableFindings {

    private static final String SQL = """
            WITH shown AS (SELECT f.document::jsonb AS document FROM identivyr.governance_finding f
                            WHERE f.finding_key = ? AND f.rule = 'G03' AND f.object_type = 'k8s.role-binding'
                              AND f.change IN ('OPENED', 'UNCHANGED', 'CHANGED')
                              AND f.evaluation_sequence = (SELECT max(e.evaluation_sequence) FROM identivyr.governance_evaluation e))
            SELECT document #>> '{detail,problem}', document #>> '{detail,observed,source}', document #>> '{detail,observed,uid}',
                   ARRAY(SELECT concat_ws('/', s ->> 'kind', coalesce(s ->> 'namespace', ''), s ->> 'name')
                           FROM jsonb_array_elements(document #> '{detail,observed,subjects}') s)
              FROM shown WHERE document #>> '{detail,kind}' = 'binding-divergence' AND document -> 'exception' = 'null'
               AND document #>> '{detail,problem}' <> 'SUBJECT_MISSING'
            """;

    private final DataSource dataSource;

    public GovernanceFindings(DataSource dataSource) {
        this.dataSource = dataSource;
    }

    @Override
    public Optional<RemediableFinding> open(String key) {
        try (Connection c = dataSource.getConnection(); PreparedStatement s = c.prepareStatement(SQL)) {
            s.setString(1, key);
            try (ResultSet row = s.executeQuery()) {
                return row.next() ? Optional.of(new RemediableFinding(key, row.getString(1), row.getString(2), row.getString(3),
                        Set.of((String[]) row.getArray(4).getArray())))
                        : Optional.empty();
            }
        } catch (SQLException e) {
            throw new RemediationStoreUnavailableException(e);
        }
    }
}
