-- 02b_session_control.sql: the only code that uses ALTER SYSTEM. Run as SYS after
-- 02_objects.sql and before 03_iam_provision.sql.
--
-- Locking an account stops new sign-ins but leaves open sessions running, including pooled
-- connections. This procedure ends them, but only for accounts the IAM process manages and has
-- already marked TERMINATED. It is owned by IAM_OPS, which cannot sign in, and only IAM_ADMIN's
-- package may run it, so ALTER SYSTEM is never held by the provisioning package itself.
whenever sqlerror exit failure rollback

create or replace procedure iam_ops.end_managed_sessions(p_username in varchar2, p_ended out pls_integer)
  authid definer
as
  v_user varchar2(128) := upper(trim(p_username));
  v_ok   pls_integer;
begin
  p_ended := 0;
  select count(*) into v_ok
    from iam_admin.iam_managed_user
   where username = v_user and status = 'TERMINATED';
  if v_ok = 0 then
    raise_application_error(-20020, 'not a terminated managed account: ' || v_user);
  end if;
  for s in (select sid, serial# as serial from v$session where username = v_user) loop
    begin
      execute immediate 'alter system kill session ''' || s.sid || ',' || s.serial || ''' immediate';
      p_ended := p_ended + 1;
    exception
      when others then
        -- ORA-00030: the session ended by itself in the meantime, which is fine.
        if sqlcode <> -30 then
          raise;
        end if;
    end;
  end loop;
end end_managed_sessions;
/

show errors procedure iam_ops.end_managed_sessions
declare
  v_n pls_integer;
begin
  select count(*) into v_n from dba_errors where owner = 'IAM_OPS';
  if v_n > 0 then
    raise_application_error(-20999, 'IAM_OPS.END_MANAGED_SESSIONS has ' || v_n || ' compilation error(s)');
  end if;
end;
/

grant execute on iam_ops.end_managed_sessions to iam_admin;
