/**
 * What the privileges of a PostgreSQL cluster allow a role to do, one privilege at a time (M2-6, ADR-049): layer L1 only.
 * It never says that rows can be read: the schema, the login and row security are other questions (M2-7).
 */
package io.identivyr.access.postgresql;
