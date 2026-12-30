# Governance laboratory: the rules against real systems

Two comparisons of the governance rules with what a real system says about itself. They are run by hand and are not a stage of the validation. Both use the connectors, the rules and the core's own reading and storing of the product, with a disposable platform database.

| Command | What it compares | Last output |
| --- | --- | --- |
| `governance-postgresql.sh` | G08 with `pg_auth_members` and `aclexplode`, read by the superuser, on PostgreSQL 16, 17 and 18 | [`postgresql-real.txt`](postgresql-real.txt) |
| `governance-directory.sh` | The approved members of a complete group (G04) with the token groups that a Samba domain controller computes | [`directory-real.txt`](directory-real.txt) |

Both need a JDK 25, Docker and the modules already built (`cd backend && ./mvnw -DskipTests install`).

- The first starts and removes its own servers. It writes the approvals with [`postgresql-approvals.sql`](../../tools/governance/postgresql-approvals.sql), and the discovery login of the lab runs the query.
- The second needs the [Active Directory laboratory](../../docs/lab/active-directory-lab.md) running, with its identities and credential. It makes objects of its own there and removes them.

The expected answers are computed from the system by code that shares nothing with the rules. A difference ends the run with an error.

What the answers mean is in the [guide](../../docs/using-governance-and-remediation.md). **Only laboratory servers and identities.** Never point these commands at a real system: they change it.
