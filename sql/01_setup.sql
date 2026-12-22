-- 01_setup.sql: create the package owner, the service account and the user profile.
-- Run once as SYS (or another user that can grant on SYS objects) in the target PDB.
-- Usage: @01_setup.sql <iam_admin_password> <sailpoint_svc_password> <mcp_gateway_password>
set verify off
whenever sqlerror exit failure rollback

-- Profile for every managed account: lockout, expiry, reuse limits and automatic
-- locking of accounts nobody has signed in to for 90 days.
create profile iam_user_profile limit
  failed_login_attempts 5
  password_lock_time    1
  password_life_time    90
  password_grace_time   7
  password_reuse_time   365
  password_reuse_max    12
  inactive_account_time 90;

-- Owner of the package, the role catalog and the audit table.
-- Every privilege is granted directly because the package runs with definer rights.
create user iam_admin identified by "&1"
  default tablespace users quota 50m on users;
-- So it can grant CREATE SESSION to new accounts.
grant create session to iam_admin with admin option;
-- CREATE SEQUENCE is needed for the audit table's identity column.
grant create table, create sequence, create procedure, create trigger, create role to iam_admin;
grant create user, alter user to iam_admin;
-- Daily expiry of agent identities.
grant create job to iam_admin;
-- To report objects a leaver owns, so a later purge moves them before any DROP USER.
grant select on sys.dba_objects to iam_admin;
-- Random initial passwords.
grant execute on sys.dbms_crypto to iam_admin;

-- Owner of the one procedure that can end sessions (02b_session_control.sql). It cannot sign
-- in, and it is the only account here holding ALTER SYSTEM, so the provisioning package never
-- does: the package may only call that procedure, which only touches terminated managed accounts.
create user iam_ops no authentication;
grant alter system to iam_ops;
grant select on sys.v_$session to iam_ops;

-- The identity governance tool connects as this account. It can only run the package.
create user sailpoint_svc identified by "&2" profile iam_user_profile;
grant create session to sailpoint_svc;

-- The MCP server's only credential (kept in a vault). It has no roles of its own: it can
-- only open proxy sessions as agent identities that were explicitly allowed to use it.
create user mcp_gateway identified by "&3" profile iam_user_profile;
grant create session to mcp_gateway;
