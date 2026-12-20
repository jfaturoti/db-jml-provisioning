-- 99_uninstall.sql: remove everything 01 to 03 created, including managed roles.
-- Run as a superuser in the same database. Intended for labs and CI, not for production.
\set ON_ERROR_STOP on
\set QUIET on
set client_min_messages = warning;
select format('drop role if exists %I', username) from iam.managed_user order by identity_type, username \gexec
select format('revoke connect on database %I from sailpoint_svc, mcp_gateway, iam_connect', current_database()) \gexec
select format('grant connect on database %I to public', current_database()) \gexec
select format('drop role if exists %I', db_role) from (select distinct db_role from iam.role_catalog) c \gexec
drop schema iam cascade;
drop role iam_connect;
drop role sailpoint_svc;
drop role mcp_gateway;
drop role iam_admin;
