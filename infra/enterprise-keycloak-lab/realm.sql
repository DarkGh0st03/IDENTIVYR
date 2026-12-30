-- The realm 'corp' as Keycloak's own database holds it, in the form of `realm.py dump`. No secret column is read.
with r as (select id from realm where name = 'corp'),
o(kind, id, name, more) as (
  select 'realm', id, 'corp', '' from r
  union all select 'client', id, client_id, enabled::text from client where realm_id in (table r)
  union all select case when client_role then 'client-role' else 'realm-role' end, id, name, '' from keycloak_role where realm_id in (table r)
  union all select 'identity-provider', internal_id, provider_alias, enabled::text from identity_provider where realm_id in (table r)
  union all select 'user-federation', id, name, '' from component
    where realm_id in (table r) and provider_type = 'org.keycloak.storage.UserStorageProvider'
  union all select 'user', u.id, username, concat_ws(' ', enabled::text, a.value)
    from user_entity u left join user_attribute a on a.user_id = u.id and a.name = 'LDAP_ID' where realm_id in (table r)
  union all select 'group', id, name, '' from keycloak_group where realm_id in (table r)),
e(kind, a, b) as (
  select 'role-of-client', id, client from keycloak_role where realm_id in (table r) and client_role
  union all select case when k.client_role then 'includes-client-role' else 'includes-realm-role' end, c.composite, c.child_role
    from composite_role c join keycloak_role k on k.id = c.child_role where k.realm_id in (table r)
  union all select 'trusts-identity-provider', realm_id, internal_id from identity_provider where realm_id in (table r)
  union all select 'trusts-directory', realm_id, id from component
    where realm_id in (table r) and provider_type = 'org.keycloak.storage.UserStorageProvider'
  union all select 'from-directory', id, federation_link from user_entity where realm_id in (table r) and federation_link is not null
  union all select 'member-of', m.user_id, m.group_id from user_group_membership m join user_entity u on u.id = m.user_id
    where u.realm_id in (table r)
  union all select 'linked-to-identity-provider', f.user_id, p.internal_id from federated_identity f
    join identity_provider p on p.provider_alias = f.identity_provider and p.realm_id = f.realm_id where f.realm_id in (table r)
  union all select case when k.client_role then 'has-client-role' else 'has-realm-role' end, m.user_id, m.role_id
    from user_role_mapping m join keycloak_role k on k.id = m.role_id where k.realm_id in (table r)
  union all select case when k.client_role then 'has-client-role' else 'has-realm-role' end, m.group_id, m.role_id
    from group_role_mapping m join keycloak_role k on k.id = m.role_id where k.realm_id in (table r)
  union all select 'subgroup-of', id, trim(parent_group) from keycloak_group where realm_id in (table r) and trim(parent_group) <> '')
select json_build_object('objects', (select json_agg(json_build_array(kind, id, name, more)) from o),
                         'relationships', (select coalesce(json_agg(json_build_array(kind, a, b)), '[]') from e));
