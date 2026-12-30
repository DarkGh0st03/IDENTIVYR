-- What a PostgreSQL server grants today, as an entry of `desiredDatabaseServers` (ADR-051 point 19).
--
-- It is what somebody has to READ before approving it, not an approval: every privilege that should not be there is in it.
-- It reads the catalogs only, and any role that may connect can run it: the discovery login is enough.
--
--   psql -X -A -t -v ON_ERROR_STOP=1 -v source=pg -f postgresql-approvals.sql "host=... dbname=shop user=..."
--
-- Run it in every database that is discovered and join the lists without repeating an entry: the memberships and the
-- privileges on the databases are the same each time. Take out the relations of the schemas that are not discovered:
-- their approval could never be verified.
--
-- Left out because no approval is needed: what an owner holds on its own object, and the CONNECT and TEMPORARY that the server
-- itself gives everybody on a new database. Privileges on columns and default privileges are not in it: see the guide.
WITH objects (kind, database, schema, name, owner, acl) AS (
    SELECT 'database', NULL::text, NULL::text, datname::text, datdba, datacl FROM pg_catalog.pg_database
    UNION ALL
    SELECT 'schema', pg_catalog.current_database()::text, NULL, nspname::text, nspowner, nspacl FROM pg_catalog.pg_namespace
     WHERE nspname !~ '^pg_(toast_)?temp_[0-9]+$'
    UNION ALL
    SELECT 'relation', pg_catalog.current_database()::text, n.nspname::text, c.relname::text, c.relowner, c.relacl
      FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
     WHERE c.relkind IN ('r', 'v', 'm', 'S', 'p', 'f') AND n.nspname NOT IN ('pg_catalog', 'information_schema', 'pg_toast')
       AND n.nspname !~ '^pg_(toast_)?temp_[0-9]+$'
), granted (kind, database, schema, name, grantee, privilege, grantable) AS (
    SELECT o.kind, o.database, o.schema, o.name, r.rolname::text, a.privilege_type, bool_or(a.is_grantable)
      FROM objects o CROSS JOIN LATERAL pg_catalog.aclexplode(o.acl) a LEFT JOIN pg_catalog.pg_roles r ON r.oid = a.grantee
     WHERE a.grantee <> o.owner AND (a.grantee = 0 OR r.oid IS NOT NULL)
       AND NOT (o.kind = 'database' AND a.grantee = 0 AND a.grantor = o.owner AND a.privilege_type IN ('CONNECT', 'TEMPORARY'))
     GROUP BY 1, 2, 3, 4, 5, 6
), grants (entry) AS (
    SELECT pg_catalog.jsonb_build_object(
               'on', pg_catalog.jsonb_strip_nulls(pg_catalog.jsonb_build_object('kind', kind, 'database', database, 'schema', schema, 'name', name)),
               'grantee', CASE WHEN grantee IS NULL THEN '{"public": true}'::jsonb ELSE pg_catalog.jsonb_build_object('role', grantee) END,
               'privileges', pg_catalog.jsonb_agg(privilege ORDER BY privilege),
               'grantable', coalesce(pg_catalog.jsonb_agg(privilege ORDER BY privilege) FILTER (WHERE grantable), '[]'))
      FROM granted GROUP BY kind, database, schema, name, grantee
), memberships (entry) AS (
    SELECT pg_catalog.jsonb_build_object('role', r.rolname, 'member', m.rolname, 'admin', bool_or(a.admin_option),
               'inherit', bool_or(a.inherit_option), 'set', bool_or(a.set_option))
      FROM pg_catalog.pg_auth_members a JOIN pg_catalog.pg_roles r ON r.oid = a.roleid JOIN pg_catalog.pg_roles m ON m.oid = a.member
     GROUP BY r.rolname, m.rolname
)
SELECT pg_catalog.jsonb_pretty(pg_catalog.jsonb_build_object('source', :'source',
           'memberships', coalesce((SELECT pg_catalog.jsonb_agg(entry ORDER BY entry) FROM memberships), '[]'),
           'grants', coalesce((SELECT pg_catalog.jsonb_agg(entry ORDER BY entry) FROM grants), '[]')));
