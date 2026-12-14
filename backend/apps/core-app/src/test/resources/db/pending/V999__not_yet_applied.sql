-- Test fixture: a migration that the database has not applied, to show that the runtime refuses
-- to start against a schema older than the code (PlatformDatabaseIT).
SELECT 1;
