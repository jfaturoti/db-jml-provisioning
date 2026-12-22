-- 99_uninstall.sql: remove everything 01 to 03 created, including managed accounts.
-- Run as SYS in the same PDB. Intended for labs and CI, not for production.
whenever sqlerror exit failure rollback
begin
  for u in (select username from iam_admin.iam_managed_user) loop
    execute immediate 'drop user ' || dbms_assert.enquote_name(u.username, false) || ' cascade';
  end loop;
  for r in (select db_role from (select distinct db_role from iam_admin.iam_role_catalog)) loop
    execute immediate 'drop role ' || dbms_assert.enquote_name(r.db_role, false);
  end loop;
end;
/
drop user iam_ops cascade;
drop user mcp_gateway cascade;
drop user sailpoint_svc cascade;
drop user iam_admin cascade;
drop profile iam_user_profile cascade;
