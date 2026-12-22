-- 03_iam_provision.sql: the joiner/mover/leaver package. Run as IAM_ADMIN.
--
-- Design rules:
--   * Only accounts in IAM_MANAGED_USER are changed, and only roles in IAM_ROLE_CATALOG
--     are granted or revoked. Anything granted outside this process is left alone.
--   * Every input is validated, and identifiers are quoted with DBMS_ASSERT before any
--     dynamic DDL runs.
--   * DDL commits on its own, so each step is audited as it happens. The audit writer is
--     an autonomous transaction, so failed requests are recorded too.
--   * Leavers are locked first, before anything else runs, so a later failure cannot
--     leave a terminated person able to sign in.
--   * Movers get their new roles before old ones are revoked, so there is no access gap.
--   * AI agents (for example an MCP server's tools) get their own identity: no password,
--     reachable only by proxy through MCP_GATEWAY, a named human owner, agent-only job
--     codes and a hard expiry. When the owner leaves, the owner's agents are locked too.
whenever sqlerror exit failure rollback

create or replace package iam_provision authid definer as
  -- Joiner: create the account with a random, already-expired password and the job's roles.
  procedure provision_user(p_hr_id in varchar2, p_username in varchar2,
                           p_job_code in varchar2, p_run_id in varchar2 default null);
  -- Mover: grant the new job's roles, then revoke catalog roles the new job does not include.
  procedure change_role(p_hr_id in varchar2, p_job_code in varchar2,
                        p_run_id in varchar2 default null);
  -- Leaver: lock and expire the account, revoke catalog roles and CREATE SESSION.
  procedure terminate_user(p_hr_id in varchar2, p_run_id in varchar2 default null);

  -- Agent joiner: AGT_<name>, no password, proxy-only through MCP_GATEWAY, owned by an
  -- active person, valid for 1 to 90 days.
  procedure provision_agent(p_agent_name in varchar2, p_owner_hr_id in varchar2,
                            p_job_code in varchar2, p_valid_days in pls_integer default 30,
                            p_run_id in varchar2 default null);
  -- Extend an agent's lifetime, up to 90 days from now. The agent must be active (or
  -- locked only by expiry) and its owner must still be an active person.
  procedure renew_agent(p_agent_name in varchar2, p_valid_days in pls_integer default 30,
                        p_run_id in varchar2 default null);
  -- Agent leaver: lock it and remove its proxy grant and roles.
  procedure retire_agent(p_agent_name in varchar2, p_run_id in varchar2 default null);
  -- Lock every agent past its expiry. A scheduler job runs this daily.
  procedure expire_agents(p_run_id in varchar2 default null);
end iam_provision;
/

create or replace package body iam_provision as

  subtype t_text is varchar2(4000);

  procedure log_event(p_run_id varchar2, p_event varchar2, p_hr_id varchar2,
                      p_username varchar2, p_detail varchar2) is
    pragma autonomous_transaction;
  begin
    insert into iam_audit (run_id, event_type, hr_id, username, detail)
    values (substr(p_run_id, 1, 64), p_event, substr(p_hr_id, 1, 20),
            substr(p_username, 1, 128), substr(p_detail, 1, 4000));
    commit;
  end log_event;

  function clean_hr_id(p varchar2) return varchar2 is
    v t_text := trim(p);
  begin
    if v is null or not regexp_like(v, '^[0-9]{1,10}$') then
      raise_application_error(-20001, 'invalid hr_id');
    end if;
    return v;
  end clean_hr_id;

  function clean_username(p varchar2) return varchar2 is
    v t_text := upper(trim(p));
  begin
    if v is null or not regexp_like(v, '^[A-Z][A-Z0-9_]{2,29}$') then
      raise_application_error(-20001, 'invalid username');
    end if;
    return dbms_assert.simple_sql_name(v);
  end clean_username;

  function clean_job(p varchar2) return varchar2 is
    v t_text := upper(trim(p));
  begin
    if v is null or not regexp_like(v, '^[A-Z0-9_]{1,30}$') then
      raise_application_error(-20001, 'invalid job code');
    end if;
    return v;
  end clean_job;

  function q(p_name varchar2) return varchar2 is
  begin
    return dbms_assert.enquote_name(p_name, false);
  end q;

  function roles_for(p_job varchar2, p_type varchar2) return sys.odcivarchar2list is
    v      sys.odcivarchar2list;
    v_type iam_job_code.identity_type%type;
  begin
    begin
      select identity_type into v_type from iam_job_code where job_code = p_job;
    exception
      when no_data_found then
        raise_application_error(-20002, 'unknown job code ' || p_job);
    end;
    if v_type <> p_type then
      raise_application_error(-20006, 'job code ' || p_job || ' is for ' || v_type
                                      || ' identities, not ' || p_type);
    end if;
    select db_role bulk collect into v
      from iam_role_catalog where job_code = p_job order by db_role;
    if v.count = 0 then
      raise_application_error(-20002, 'unknown job code ' || p_job);
    end if;
    return v;
  end roles_for;

  function all_catalog_roles return sys.odcivarchar2list is
    v sys.odcivarchar2list;
  begin
    select distinct db_role bulk collect into v from iam_role_catalog order by db_role;
    return v;
  end all_catalog_roles;

  function in_list(p_list sys.odcivarchar2list, p_value varchar2) return boolean is
  begin
    for i in 1 .. p_list.count loop
      if p_list(i) = p_value then
        return true;
      end if;
    end loop;
    return false;
  end in_list;

  -- One character from p_alphabet, chosen with DBMS_CRYPTO random bytes. Bytes that would
  -- bias the result toward the start of the alphabet are thrown away and redrawn.
  function random_char(p_alphabet varchar2) return varchar2 is
    v_len   pls_integer := length(p_alphabet);
    v_limit pls_integer := trunc(256 / v_len) * v_len;
    v_byte  pls_integer;
  begin
    loop
      v_byte := to_number(rawtohex(dbms_crypto.randombytes(1)), 'XX');
      exit when v_byte < v_limit;
    end loop;
    return substr(p_alphabet, mod(v_byte, v_len) + 1, 1);
  end random_char;

  function new_password return varchar2 is
    c_upper constant varchar2(26) := 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
    c_lower constant varchar2(26) := 'abcdefghijklmnopqrstuvwxyz';
    c_digit constant varchar2(10) := '0123456789';
    v_pw    varchar2(18);
  begin
    -- 18 characters, about 100 random bits: an uppercase letter first, 15 random letters
    -- or digits, then a lowercase letter and a digit, so common complexity rules pass.
    -- The value is never stored, logged or returned: the account starts expired, and the
    -- first credential goes through the normal password-reset or directory sign-in process.
    v_pw := random_char(c_upper);
    for i in 1 .. 15 loop
      v_pw := v_pw || random_char(c_upper || c_lower || c_digit);
    end loop;
    return v_pw || random_char(c_lower) || random_char(c_digit);
  end new_password;

  procedure run_ddl(p_run_id varchar2, p_hr_id varchar2, p_user varchar2,
                    p_stmt varchar2, p_log_text varchar2) is
  begin
    execute immediate p_stmt;
    log_event(p_run_id, 'STEP', p_hr_id, p_user, p_log_text);
  end run_ddl;

  -- Revoke a role or privilege, treating "not granted" as already done.
  procedure revoke_if_held(p_run_id varchar2, p_hr_id varchar2, p_user varchar2,
                           p_what varchar2) is
    e_role_not_granted exception;
    e_priv_not_granted exception;
    pragma exception_init(e_role_not_granted, -1951);
    pragma exception_init(e_priv_not_granted, -1952);
  begin
    run_ddl(p_run_id, p_hr_id, p_user,
            'revoke ' || p_what || ' from ' || q(p_user), 'revoke ' || p_what);
  exception
    when e_role_not_granted or e_priv_not_granted then
      null;
  end revoke_if_held;

  -- Record the failure, then raise it again with the original application error code.
  procedure fail(p_run_id varchar2, p_hr_id varchar2, p_user varchar2,
                 p_code number, p_message varchar2) is
  begin
    log_event(p_run_id, 'FAILED', p_hr_id, p_user, p_message);
    if p_code between -20999 and -20000 then
      raise_application_error(p_code, regexp_replace(p_message, '^ORA-[0-9]+: '));
    end if;
    raise_application_error(-20009, p_message);
  end fail;

  -- End the open sessions of an account that is already locked and marked TERMINATED.
  -- ALTER USER commits on its own, so by now no new sign-in or pooled reconnect can succeed.
  -- A failure here is logged, not raised: the account is already locked.
  procedure end_sessions(p_run_id varchar2, p_hr_id varchar2, p_user varchar2) is
    v_n pls_integer;
  begin
    iam_ops.end_managed_sessions(p_user, v_n);
    if v_n > 0 then
      log_event(p_run_id, 'SESSIONS_ENDED', p_hr_id, p_user, v_n || ' session(s) ended');
    end if;
  exception
    when others then
      log_event(p_run_id, 'FAILED', p_hr_id, p_user, 'ending sessions: ' || sqlerrm);
  end end_sessions;

  -- Shut an agent identity down: lock it, end its proxy path, remove its roles.
  procedure lock_agent(p_run_id varchar2, p_user varchar2, p_reason varchar2) is
  begin
    log_event(p_run_id, 'AGENT_LOCK', null, p_user, p_reason);
    run_ddl(p_run_id, null, p_user, 'alter user ' || q(p_user) || ' account lock',
            'lock agent account');
    begin
      run_ddl(p_run_id, null, p_user,
              'alter user ' || q(p_user) || ' revoke connect through mcp_gateway',
              'revoke proxy through MCP_GATEWAY');
    exception
      when others then
        log_event(p_run_id, 'STEP', null, p_user, 'proxy revoke skipped: ' || sqlerrm);
    end;
    for r in (select distinct db_role from iam_role_catalog) loop
      revoke_if_held(p_run_id, null, p_user, q(r.db_role));
    end loop;
    revoke_if_held(p_run_id, null, p_user, 'create session');
    update iam_managed_user set status = 'TERMINATED', updated_at = systimestamp
     where username = p_user;
    commit;
    end_sessions(p_run_id, null, p_user);
  end lock_agent;

  procedure provision_user(p_hr_id in varchar2, p_username in varchar2,
                           p_job_code in varchar2, p_run_id in varchar2 default null) is
    v_hr      t_text;
    v_user    t_text;
    v_job     t_text;
    v_roles   sys.odcivarchar2list;
    v_row     iam_managed_user%rowtype;
    v_n       pls_integer;
    v_created boolean := false;
    v_code    number;
    v_msg     t_text;
  begin
    v_hr    := clean_hr_id(p_hr_id);
    v_user  := clean_username(p_username);
    v_job   := clean_job(p_job_code);
    v_roles := roles_for(v_job, 'HUMAN');

    begin
      select * into v_row from iam_managed_user where hr_id = v_hr;
      if v_row.status = 'ACTIVE' and v_row.username = v_user and v_row.job_code = v_job then
        log_event(p_run_id, 'NOOP', v_hr, v_user, 'already provisioned for ' || v_job);
        return;
      end if;
      raise_application_error(-20003, 'hr_id ' || v_hr || ' already maps to ' || v_row.username
        || ' (' || v_row.status || '); use change_role or review it as a rehire');
    exception
      when no_data_found then
        null;
    end;

    select count(*) into v_n from all_users where username = v_user;
    if v_n > 0 then
      raise_application_error(-20003, 'account ' || v_user || ' already exists and is not managed here');
    end if;

    log_event(p_run_id, 'PROVISION', v_hr, v_user, 'job ' || v_job);
    run_ddl(p_run_id, v_hr, v_user,
            'create user ' || q(v_user) || ' identified by "' || new_password || '"'
            || ' profile iam_user_profile password expire',
            'create user (random password, expired, profile IAM_USER_PROFILE)');
    v_created := true;
    insert into iam_managed_user (username, identity_type, hr_id, job_code, status)
    values (v_user, 'HUMAN', v_hr, v_job, 'ACTIVE');
    commit;

    run_ddl(p_run_id, v_hr, v_user, 'grant create session to ' || q(v_user), 'grant CREATE SESSION');
    for i in 1 .. v_roles.count loop
      run_ddl(p_run_id, v_hr, v_user, 'grant ' || q(v_roles(i)) || ' to ' || q(v_user),
              'grant ' || v_roles(i));
    end loop;
    log_event(p_run_id, 'DONE', v_hr, v_user, 'provisioned with ' || v_roles.count || ' role(s)');
  exception
    when others then
      v_code := sqlcode;
      v_msg  := sqlerrm;
      rollback;
      if v_created then
        -- Fail closed: a half-built account stays locked until someone reviews it.
        begin
          execute immediate 'alter user ' || q(v_user) || ' account lock';
          update iam_managed_user set status = 'FAILED', updated_at = systimestamp
           where hr_id = v_hr;
          commit;
          v_msg := v_msg || ' (account locked for review)';
        exception
          when others then
            v_msg := v_msg || ' (lock after failure also failed: ' || sqlerrm || ')';
        end;
      end if;
      fail(p_run_id, nvl(v_hr, p_hr_id), nvl(v_user, p_username), v_code, v_msg);
  end provision_user;

  procedure change_role(p_hr_id in varchar2, p_job_code in varchar2,
                        p_run_id in varchar2 default null) is
    v_hr   t_text;
    v_job  t_text;
    v_new  sys.odcivarchar2list;
    v_all  sys.odcivarchar2list;
    v_row  iam_managed_user%rowtype;
    v_code number;
    v_msg  t_text;
  begin
    v_hr  := clean_hr_id(p_hr_id);
    v_job := clean_job(p_job_code);
    v_new := roles_for(v_job, 'HUMAN');

    begin
      select * into v_row from iam_managed_user where hr_id = v_hr;
    exception
      when no_data_found then
        raise_application_error(-20004, 'no managed account for hr_id ' || v_hr);
    end;
    if v_row.status <> 'ACTIVE' then
      raise_application_error(-20005, 'account ' || v_row.username || ' is ' || v_row.status);
    end if;
    if v_row.job_code = v_job then
      log_event(p_run_id, 'NOOP', v_hr, v_row.username, 'already in ' || v_job);
      return;
    end if;

    log_event(p_run_id, 'MOVE', v_hr, v_row.username, v_row.job_code || ' -> ' || v_job);
    for i in 1 .. v_new.count loop
      run_ddl(p_run_id, v_hr, v_row.username,
              'grant ' || q(v_new(i)) || ' to ' || q(v_row.username), 'grant ' || v_new(i));
    end loop;
    v_all := all_catalog_roles;
    for i in 1 .. v_all.count loop
      if not in_list(v_new, v_all(i)) then
        revoke_if_held(p_run_id, v_hr, v_row.username, q(v_all(i)));
      end if;
    end loop;
    update iam_managed_user set job_code = v_job, updated_at = systimestamp where hr_id = v_hr;
    commit;
    log_event(p_run_id, 'DONE', v_hr, v_row.username, 'now ' || v_job);
  exception
    when others then
      v_code := sqlcode;
      v_msg  := sqlerrm;
      rollback;
      fail(p_run_id, nvl(v_hr, p_hr_id), v_row.username, v_code, v_msg);
  end change_role;

  procedure terminate_user(p_hr_id in varchar2, p_run_id in varchar2 default null) is
    v_hr   t_text;
    v_all  sys.odcivarchar2list;
    v_row  iam_managed_user%rowtype;
    v_n    pls_integer;
    v_code number;
    v_msg  t_text;
  begin
    v_hr := clean_hr_id(p_hr_id);
    begin
      select * into v_row from iam_managed_user where hr_id = v_hr;
    exception
      when no_data_found then
        raise_application_error(-20004, 'no managed account for hr_id ' || v_hr);
    end;
    if v_row.status = 'TERMINATED' then
      log_event(p_run_id, 'NOOP', v_hr, v_row.username, 'already terminated');
      return;
    end if;

    log_event(p_run_id, 'TERMINATE', v_hr, v_row.username, 'job ' || v_row.job_code);
    -- Lock first, so nothing that fails later can leave the account usable.
    run_ddl(p_run_id, v_hr, v_row.username,
            'alter user ' || q(v_row.username) || ' account lock password expire',
            'lock account and expire password');
    v_all := all_catalog_roles;
    for i in 1 .. v_all.count loop
      revoke_if_held(p_run_id, v_hr, v_row.username, q(v_all(i)));
    end loop;
    revoke_if_held(p_run_id, v_hr, v_row.username, 'create session');
    update iam_managed_user set status = 'TERMINATED', updated_at = systimestamp
     where hr_id = v_hr;
    commit;

    -- No orphaned agents: anything this person owns stops working with them.
    for a in (select username from iam_managed_user
               where identity_type = 'AGENT' and owner_hr_id = v_hr and status = 'ACTIVE') loop
      lock_agent(p_run_id, a.username, 'owner hr_id ' || v_hr || ' terminated');
    end loop;

    -- A leaver should own nothing: application objects belong to schema owners. Anything owned
    -- is reported, because a later DROP USER ... CASCADE would delete it.
    select count(*) into v_n from dba_objects where owner = v_row.username;
    if v_n > 0 then
      log_event(p_run_id, 'OWNED_OBJECTS', v_hr, v_row.username,
                v_n || ' object(s) owned; move them before any DROP USER');
    end if;

    -- Locking stops new sign-ins but not sessions already open. The lock is committed, so
    -- end them now through IAM_OPS, which holds ALTER SYSTEM so this package does not.
    end_sessions(p_run_id, v_hr, v_row.username);
    log_event(p_run_id, 'DONE', v_hr, v_row.username, 'terminated');
  exception
    when others then
      v_code := sqlcode;
      v_msg  := sqlerrm;
      rollback;
      fail(p_run_id, nvl(v_hr, p_hr_id), v_row.username, v_code, v_msg);
  end terminate_user;

  function agent_username(p_name varchar2) return varchar2 is
    v t_text := upper(trim(p_name));
  begin
    if v is null or not regexp_like(v, '^[A-Z][A-Z0-9_]{2,25}$') then
      raise_application_error(-20001, 'invalid agent name');
    end if;
    return dbms_assert.simple_sql_name('AGT_' || v);
  end agent_username;

  procedure provision_agent(p_agent_name in varchar2, p_owner_hr_id in varchar2,
                            p_job_code in varchar2, p_valid_days in pls_integer default 30,
                            p_run_id in varchar2 default null) is
    v_user    t_text;
    v_owner   t_text;
    v_job     t_text;
    v_roles   sys.odcivarchar2list;
    v_status  iam_managed_user.status%type;
    v_type    iam_managed_user.identity_type%type;
    v_n       pls_integer;
    v_created boolean := false;
    v_code    number;
    v_msg     t_text;
  begin
    v_user  := agent_username(p_agent_name);
    v_owner := clean_hr_id(p_owner_hr_id);
    v_job   := clean_job(p_job_code);
    v_roles := roles_for(v_job, 'AGENT');
    if p_valid_days is null or p_valid_days not between 1 and 90 then
      raise_application_error(-20001, 'valid_days must be between 1 and 90');
    end if;

    begin
      select status, identity_type into v_status, v_type
        from iam_managed_user where hr_id = v_owner;
    exception
      when no_data_found then
        raise_application_error(-20004, 'owner hr_id ' || v_owner || ' is not a managed person');
    end;
    if v_type <> 'HUMAN' or v_status <> 'ACTIVE' then
      raise_application_error(-20005, 'owner hr_id ' || v_owner || ' is not an active person');
    end if;

    select count(*) into v_n from all_users where username = v_user;
    if v_n > 0 then
      raise_application_error(-20003, 'account ' || v_user || ' already exists');
    end if;

    log_event(p_run_id, 'AGENT_PROVISION', null, v_user,
              'owner ' || v_owner || ', job ' || v_job || ', valid ' || p_valid_days || ' day(s)');
    -- NO AUTHENTICATION: the agent has no password to leak or rotate. It can only be
    -- reached as a proxy session from MCP_GATEWAY, and only after the grant below.
    run_ddl(p_run_id, null, v_user,
            'create user ' || q(v_user) || ' no authentication profile iam_user_profile',
            'create agent user (no authentication)');
    v_created := true;
    insert into iam_managed_user (username, identity_type, owner_hr_id, expires_at, job_code, status)
    values (v_user, 'AGENT', v_owner, systimestamp + numtodsinterval(p_valid_days, 'DAY'),
            v_job, 'ACTIVE');
    commit;

    run_ddl(p_run_id, null, v_user, 'grant create session to ' || q(v_user), 'grant CREATE SESSION');
    for i in 1 .. v_roles.count loop
      run_ddl(p_run_id, null, v_user, 'grant ' || q(v_roles(i)) || ' to ' || q(v_user),
              'grant ' || v_roles(i));
    end loop;
    run_ddl(p_run_id, null, v_user,
            'alter user ' || q(v_user) || ' grant connect through mcp_gateway',
            'allow proxy through MCP_GATEWAY');
    log_event(p_run_id, 'DONE', null, v_user, 'agent provisioned with ' || v_roles.count || ' role(s)');
  exception
    when others then
      v_code := sqlcode;
      v_msg  := sqlerrm;
      rollback;
      if v_created then
        begin
          execute immediate 'alter user ' || q(v_user) || ' account lock';
          update iam_managed_user set status = 'FAILED', updated_at = systimestamp
           where username = v_user;
          commit;
          v_msg := v_msg || ' (account locked for review)';
        exception
          when others then
            v_msg := v_msg || ' (lock after failure also failed: ' || sqlerrm || ')';
        end;
      end if;
      fail(p_run_id, null, nvl(v_user, p_agent_name), v_code, v_msg);
  end provision_agent;

  procedure renew_agent(p_agent_name in varchar2, p_valid_days in pls_integer default 30,
                        p_run_id in varchar2 default null) is
    v_user    t_text;
    v_row     iam_managed_user%rowtype;
    v_owner   iam_managed_user%rowtype;
    v_expired boolean;
    v_roles   sys.odcivarchar2list;
    v_locks   pls_integer;
    v_code    number;
    v_msg     t_text;
  begin
    v_user := agent_username(p_agent_name);
    if p_valid_days is null or p_valid_days not between 1 and 90 then
      raise_application_error(-20001, 'valid_days must be between 1 and 90');
    end if;
    begin
      select * into v_row from iam_managed_user
       where username = v_user and identity_type = 'AGENT';
    exception
      when no_data_found then
        raise_application_error(-20004, 'no managed agent ' || v_user);
    end;
    begin
      select * into v_owner from iam_managed_user where hr_id = v_row.owner_hr_id;
    exception
      when no_data_found then
        v_owner.status := 'MISSING';
    end;
    if v_owner.status <> 'ACTIVE' then
      raise_application_error(-20005, 'owner hr_id ' || v_row.owner_hr_id || ' is not an active person');
    end if;

    -- Only an agent locked because it expired can come back this way. One retired on
    -- request, or locked because its owner left, needs a new request.
    select count(*) into v_locks from iam_audit
     where username = v_user and event_type = 'AGENT_LOCK' and detail not like 'expired %'
       and event_ts > v_row.created_at;
    if v_row.status = 'FAILED' or (v_row.status = 'TERMINATED' and v_locks > 0) then
      raise_application_error(-20005, 'agent ' || v_user || ' was ' || lower(v_row.status)
                                      || ' for a reason other than expiry; submit a new request');
    end if;
    v_expired := v_row.status = 'TERMINATED';

    log_event(p_run_id, 'AGENT_RENEW', null, v_user,
              'valid ' || p_valid_days || ' more day(s), owner ' || v_row.owner_hr_id);
    if v_expired then
      v_roles := roles_for(v_row.job_code, 'AGENT');
      run_ddl(p_run_id, null, v_user, 'grant create session to ' || q(v_user), 'grant CREATE SESSION');
      for i in 1 .. v_roles.count loop
        run_ddl(p_run_id, null, v_user, 'grant ' || q(v_roles(i)) || ' to ' || q(v_user),
                'grant ' || v_roles(i));
      end loop;
      run_ddl(p_run_id, null, v_user,
              'alter user ' || q(v_user) || ' grant connect through mcp_gateway',
              'allow proxy through MCP_GATEWAY');
      run_ddl(p_run_id, null, v_user, 'alter user ' || q(v_user) || ' account unlock',
              'unlock agent account');
    end if;
    update iam_managed_user
       set status = 'ACTIVE', updated_at = systimestamp,
           expires_at = systimestamp + numtodsinterval(p_valid_days, 'DAY')
     where username = v_user;
    commit;
    log_event(p_run_id, 'DONE', null, v_user, 'agent renewed');
  exception
    when others then
      v_code := sqlcode;
      v_msg  := sqlerrm;
      rollback;
      fail(p_run_id, null, nvl(v_user, p_agent_name), v_code, v_msg);
  end renew_agent;

  procedure retire_agent(p_agent_name in varchar2, p_run_id in varchar2 default null) is
    v_user   t_text;
    v_status iam_managed_user.status%type;
    v_code   number;
    v_msg    t_text;
  begin
    v_user := agent_username(p_agent_name);
    begin
      select status into v_status from iam_managed_user
       where username = v_user and identity_type = 'AGENT';
    exception
      when no_data_found then
        raise_application_error(-20004, 'no managed agent ' || v_user);
    end;
    if v_status = 'TERMINATED' then
      log_event(p_run_id, 'NOOP', null, v_user, 'already retired');
      return;
    end if;
    lock_agent(p_run_id, v_user, 'retired on request');
    log_event(p_run_id, 'DONE', null, v_user, 'agent retired');
  exception
    when others then
      v_code := sqlcode;
      v_msg  := sqlerrm;
      rollback;
      fail(p_run_id, null, nvl(v_user, p_agent_name), v_code, v_msg);
  end retire_agent;

  procedure expire_agents(p_run_id in varchar2 default null) is
    v_n pls_integer := 0;
  begin
    for a in (select username, expires_at from iam_managed_user
               where identity_type = 'AGENT' and status = 'ACTIVE'
                 and expires_at <= systimestamp) loop
      begin
        lock_agent(p_run_id, a.username,
                   'expired ' || to_char(a.expires_at, 'YYYY-MM-DD HH24:MI'));
        v_n := v_n + 1;
      exception
        when others then
          -- Keep going: one failure must not leave the other expired agents active.
          log_event(p_run_id, 'FAILED', null, a.username, sqlerrm);
      end;
    end loop;
    log_event(p_run_id, 'EXPIRE_RUN', null, null, v_n || ' agent(s) locked');
  end expire_agents;

end iam_provision;
/

-- Stop here if either part compiled with errors (CREATE PACKAGE does not raise on them).
show errors package iam_provision
show errors package body iam_provision
declare
  v_n pls_integer;
begin
  select count(*) into v_n from user_errors where name = 'IAM_PROVISION';
  if v_n > 0 then
    raise_application_error(-20999, 'IAM_PROVISION has ' || v_n || ' compilation error(s)');
  end if;
end;
/

grant execute on iam_provision to sailpoint_svc;

-- Daily sweep that locks agents past their expiry.
begin
  dbms_scheduler.create_job(
    job_name        => 'IAM_EXPIRE_AGENTS',
    job_type        => 'PLSQL_BLOCK',
    job_action      => 'begin iam_provision.expire_agents(''scheduler-'' || to_char(sysdate, ''YYYYMMDD'')); end;',
    start_date      => systimestamp,
    repeat_interval => 'FREQ=DAILY;BYHOUR=2',
    enabled         => true,
    comments        => 'Lock AI agent identities past their expiry');
end;
/
