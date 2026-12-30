-- The relationships as the catalogs have them, read by the superuser: one line for each, "type, id, relationship type, type, id".
-- An entry of an access list has no identifier: its name says the object, the grantee and the grantor.
WITH db AS (SELECT oid AS d FROM pg_database WHERE datname = current_database()),
relations AS (SELECT c.* FROM pg_class c WHERE c.relnamespace IN ('a'::regnamespace, 'b'::regnamespace) AND c.relkind IN ('r', 'v', 'm', 'S', 'p', 'f')),
schemas AS (SELECT * FROM pg_namespace WHERE nspname !~ '^pg_(toast_)?temp_'),
lists AS (
  SELECT 'database:' || oid AS key, 'pg.database' AS type, oid::text AS id, datacl AS acl FROM pg_database
  UNION ALL SELECT 'schema:' || d || '.' || oid, 'pg.schema', d || '.' || oid, nspacl FROM schemas, db
  UNION ALL SELECT 'default:' || d || '.' || oid, 'pg.default-acl', d || '.' || oid, defaclacl FROM pg_default_acl, db
  UNION ALL SELECT 'relation:' || d || '.' || oid, 'pg.relation', d || '.' || oid, relacl FROM relations, db
  UNION ALL SELECT 'column:' || d || '.' || r.oid || '.' || attnum, 'pg.relation', d || '.' || r.oid, attacl
    FROM relations r JOIN pg_attribute ON attrelid = r.oid, db WHERE attnum > 0 AND NOT attisdropped),
entries AS (SELECT DISTINCT key || '/' || CASE grantee WHEN 0 THEN 'public' ELSE grantee::text END || '/' || grantor AS entry, type, id, grantee, grantor
  FROM lists, aclexplode(acl))
SELECT 'pg.membership', oid::text, 'pg.granted-role', 'pg.role', roleid::text FROM pg_auth_members
UNION ALL SELECT 'pg.membership', oid::text, 'pg.member', 'pg.role', member::text FROM pg_auth_members
UNION ALL SELECT 'pg.membership', oid::text, 'pg.granted-by', 'pg.role', grantor::text FROM pg_auth_members
UNION ALL SELECT 'pg.database', oid::text, 'pg.owned-by', 'pg.role', datdba::text FROM pg_database
UNION ALL SELECT 'pg.schema', d || '.' || oid, 'pg.owned-by', 'pg.role', nspowner::text FROM schemas, db
UNION ALL SELECT 'pg.relation', d || '.' || oid, 'pg.owned-by', 'pg.role', relowner::text FROM relations, db
UNION ALL SELECT 'pg.default-acl', d || '.' || oid, 'pg.default-for-role', 'pg.role', defaclrole::text FROM pg_default_acl, db
UNION ALL SELECT 'pg.policy', d || '.' || p.oid, 'pg.policy-on', 'pg.relation', d || '.' || polrelid FROM pg_policy p JOIN relations r ON r.oid = polrelid, db
UNION ALL SELECT DISTINCT 'pg.policy', d || '.' || p.oid, 'pg.policy-role', 'pg.role', role::text
  FROM pg_policy p JOIN relations r ON r.oid = polrelid, unnest(polroles) role, db WHERE role <> 0
UNION ALL SELECT 'pg.acl-entry', entry, 'pg.acl-on', type, id FROM entries
UNION ALL SELECT 'pg.acl-entry', entry, 'pg.acl-grantee', 'pg.role', grantee::text FROM entries WHERE grantee <> 0
UNION ALL SELECT 'pg.acl-entry', entry, 'pg.acl-grantor', 'pg.role', grantor::text FROM entries;
