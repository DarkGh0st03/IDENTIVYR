-- The objects of the golden cases of the preparation of M2-6 (docs/07-implementation-roadmap/m2/prototypes/pg_golden_cases.py), unchanged
-- but for the prefix that privileges.sh adds to the names.
CREATE SCHEMA s AUTHORIZATION g_owner; GRANT USAGE ON SCHEMA s TO PUBLIC; CREATE SCHEMA h AUTHORIZATION g_owner; GRANT USAGE ON SCHEMA h TO u_usage;
SET ROLE g_owner;
CREATE TABLE s.plain (id int, a int, b int); INSERT INTO s.plain VALUES (1, 1, 1); GRANT SELECT ON s.plain TO g_read, u_direct, u_byp, u_in_byp;
CREATE TABLE s.dflt (id int);
CREATE TABLE s.pub (id int); INSERT INTO s.pub VALUES (1); GRANT SELECT ON s.pub TO PUBLIC;
CREATE TABLE s.cols (id int, a int, b int); INSERT INTO s.cols VALUES (1, 1, 1); GRANT SELECT (id, a) ON s.cols TO u_col; GRANT SELECT (b) ON s.cols TO PUBLIC;
CREATE TABLE h.t (id int); INSERT INTO h.t VALUES (1); GRANT SELECT ON h.t TO PUBLIC;
CREATE TABLE s.rls (id int, who text); INSERT INTO s.rls VALUES (1, 'u_pol'), (2, 'x'); ALTER TABLE s.rls ENABLE ROW LEVEL SECURITY;
GRANT SELECT ON s.rls TO PUBLIC; CREATE POLICY p ON s.rls FOR SELECT TO g_pol USING (who = current_user);
CREATE TABLE s.forced (id int); INSERT INTO s.forced VALUES (1); ALTER TABLE s.forced ENABLE ROW LEVEL SECURITY; ALTER TABLE s.forced FORCE ROW LEVEL SECURITY;
CREATE TABLE s.restr (id int); INSERT INTO s.restr VALUES (1); ALTER TABLE s.restr ENABLE ROW LEVEL SECURITY; GRANT SELECT ON s.restr TO PUBLIC;
CREATE POLICY only_restrictive ON s.restr AS RESTRICTIVE FOR SELECT TO PUBLIC USING (true);
CREATE TABLE s.wrongcmd (id int); INSERT INTO s.wrongcmd VALUES (1); ALTER TABLE s.wrongcmd ENABLE ROW LEVEL SECURITY; GRANT SELECT ON s.wrongcmd TO PUBLIC;
CREATE POLICY for_update ON s.wrongcmd FOR UPDATE TO PUBLIC USING (true);
CREATE TABLE s.parent (id int) PARTITION BY LIST (id); CREATE TABLE s.part PARTITION OF s.parent FOR VALUES IN (1); INSERT INTO s.parent VALUES (1); GRANT SELECT ON s.parent TO u_direct;
CREATE VIEW s.v AS SELECT id FROM s.dflt; GRANT SELECT ON s.v TO u_direct; CREATE VIEW s.vi WITH (security_invoker = true) AS SELECT id FROM s.dflt; GRANT SELECT ON s.vi TO u_direct;
CREATE SEQUENCE s.q; GRANT USAGE ON SEQUENCE s.q TO u_direct;
ALTER DEFAULT PRIVILEGES IN SCHEMA s GRANT SELECT ON TABLES TO u_none; CREATE TABLE s.later (id int); INSERT INTO s.later VALUES (1);
RESET ROLE;
CREATE TABLE s.mine (id int); INSERT INTO s.mine VALUES (1); ALTER TABLE s.mine OWNER TO u_owner; REVOKE ALL ON s.mine FROM u_owner;
CREATE TABLE s.empty (id int); ALTER TABLE s.empty OWNER TO u_owner; REVOKE ALL ON s.empty FROM u_owner; GRANT INSERT ON s.empty TO u_none; REVOKE INSERT ON s.empty FROM u_none;
CREATE TABLE s.dbowned (id int); INSERT INTO s.dbowned VALUES (1); GRANT SELECT ON s.dbowned TO pg_database_owner;
CREATE TABLE s.ddl (id int); GRANT TRIGGER ON s.ddl TO u_direct; GRANT MAINTAIN ON s.ddl TO u_inh;
