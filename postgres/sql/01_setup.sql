-- 01_setup.sql: package owner, service accounts and database access.
-- Run once as a superuser (or rds_superuser on Amazon RDS) in the target database:
--   psql -v svc_pw=... -v gw_pw=... -f 01_setup.sql
-- Requires PostgreSQL 16 or later: CREATEROLE is limited to roles the holder created,
-- and role grants accept the INHERIT and SET options.
\set ON_ERROR_STOP on
\set QUIET on

do $$
begin
  if current_setting('server_version_num')::int < 160000 then
    raise exception 'PostgreSQL 16 or later is required (this is %)', current_setting('server_version');
  end if;
end $$;

-- Owner of the iam schema and its functions. It never signs in: install scripts reach it
-- with SET ROLE. On 16+, CREATEROLE only lets it manage roles it created itself.
create role iam_admin nologin createrole;
-- Lets the package end sessions of leavers and retired agents. It cannot signal
-- superuser sessions.
grant pg_signal_backend to iam_admin;

-- The identity governance tool connects as this role. It can only run the package.
create role sailpoint_svc login password :'svc_pw';

-- The MCP server's only credential (kept in a vault). It holds no privileges of its own:
-- it can only SET ROLE to agent roles that were granted to it.
create role mcp_gateway login password :'gw_pw';

create schema iam authorization iam_admin;
revoke all on schema iam from public;

-- Connecting to this database is granted per role, not to everyone.
select format('revoke connect on database %I from public', current_database()) \gexec
select format('grant connect on database %I to sailpoint_svc, mcp_gateway', current_database()) \gexec
