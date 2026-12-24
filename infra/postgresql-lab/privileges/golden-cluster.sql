-- The roles of the golden cases of the preparation of M2-6 (docs/07-implementation-roadmap/m2/prototypes/pg_golden_cases.py), unchanged
-- but for the prefix that privileges.sh adds to the names.
CREATE ROLE g_owner NOLOGIN; CREATE ROLE g_read NOLOGIN; CREATE ROLE g_write NOLOGIN; CREATE ROLE g_mid NOLOGIN; CREATE ROLE g_noinh NOLOGIN;
CREATE ROLE g_dbo NOLOGIN; CREATE ROLE g_pol NOLOGIN; CREATE ROLE g_over NOLOGIN SUPERUSER; CREATE ROLE g_byp NOLOGIN BYPASSRLS;
CREATE ROLE u_none LOGIN; CREATE ROLE u_direct LOGIN; CREATE ROLE u_inh LOGIN; CREATE ROLE u_set LOGIN; CREATE ROLE u_attr LOGIN NOINHERIT;
CREATE ROLE u_attr2 LOGIN NOINHERIT; CREATE ROLE u_admin LOGIN; CREATE ROLE u_chain LOGIN; CREATE ROLE u_break LOGIN; CREATE ROLE u_two LOGIN;
CREATE ROLE u_owner LOGIN; CREATE ROLE u_member_owner LOGIN; CREATE ROLE u_dbo LOGIN; CREATE ROLE u_dbo_set LOGIN; CREATE ROLE u_super LOGIN SUPERUSER;
CREATE ROLE u_in_super LOGIN; CREATE ROLE u_readall LOGIN; CREATE ROLE u_writeall LOGIN; CREATE ROLE u_maint LOGIN; CREATE ROLE u_byp LOGIN BYPASSRLS;
CREATE ROLE u_in_byp LOGIN; CREATE ROLE u_col LOGIN; CREATE ROLE u_nousage LOGIN; CREATE ROLE u_usage LOGIN; CREATE ROLE u_nologin NOLOGIN; CREATE ROLE u_noconn LOGIN;
CREATE ROLE u_zero LOGIN CONNECTION LIMIT 0; CREATE ROLE u_expired LOGIN VALID UNTIL '2000-01-01'; CREATE ROLE u_createrole LOGIN CREATEROLE; CREATE ROLE u_pol LOGIN;
GRANT g_read TO u_inh; GRANT g_read TO u_set WITH INHERIT FALSE, SET TRUE; GRANT g_read TO u_attr; GRANT g_read TO u_attr2 WITH INHERIT TRUE;
GRANT g_read TO u_admin WITH ADMIN TRUE, INHERIT FALSE, SET FALSE; GRANT g_read TO g_mid; GRANT g_mid TO u_chain;
GRANT g_read TO g_noinh WITH INHERIT FALSE; GRANT g_noinh TO u_break;
GRANT g_read TO g_byp WITH ADMIN TRUE; GRANT g_read TO u_two WITH INHERIT FALSE GRANTED BY postgres; GRANT g_read TO u_two WITH INHERIT TRUE GRANTED BY g_byp;
GRANT g_owner TO u_member_owner; GRANT g_dbo TO u_dbo; GRANT g_dbo TO u_dbo_set WITH INHERIT FALSE; GRANT g_over TO u_in_super; GRANT g_byp TO u_in_byp;
GRANT pg_read_all_data TO u_readall; GRANT pg_write_all_data TO u_writeall; GRANT pg_maintain TO u_maint; GRANT g_read TO u_nologin; GRANT g_read TO u_expired; GRANT g_read TO u_zero;
GRANT g_pol TO u_pol;
