-- 03_iam.sql: the joiner/mover/leaver functions. Run as the same superuser after 02.
--
-- Differences from the Oracle version, by design:
--   * DDL is transactional here, so each request is all or nothing. A failure rolls back
--     every step, then the FAILED row is written after the rollback and the function
--     returns 'ERROR <sqlstate>: <message>' instead of raising, so the audit row survives.
--   * New login roles get no password. Nobody knows an initial credential; the first one
--     comes through the reset process or directory sign-in (LDAP, certificate, IAM token).
--     This also keeps passwords out of server logs, which can record CREATE ROLE text.
--   * Leavers' open sessions are ended with pg_terminate_backend, not only reported, in a
--     separate call after the termination commits (see iam.end_terminated_sessions).
--   * Agents are NOLOGIN roles the gateway reaches with SET ROLE (there is no proxy login).
--
-- Every function that runs with the owner's rights pins search_path, and every dynamic
-- statement quotes names with format('%I').
\set ON_ERROR_STOP on
\set QUIET on
set role iam_admin;

-- ---------- internal helpers (not executable by the service account) ----------

create or replace function iam.log(p_run_id text, p_event text, p_hr_id text,
                                   p_username text, p_detail text)
returns void language sql set search_path = pg_catalog as $$
  insert into iam.audit (run_id, event_type, hr_id, username, detail)
  values (left(p_run_id, 64), p_event, left(p_hr_id, 20), left(p_username, 128), left(p_detail, 4000));
$$;

create or replace function iam.clean_hr_id(p text) returns text
language plpgsql set search_path = pg_catalog as $$
declare v text := btrim(p);
begin
  if v is null or v !~ '^[0-9]{1,10}$' then
    raise exception using errcode = 'IA001', message = 'invalid hr_id';
  end if;
  return v;
end $$;

create or replace function iam.clean_username(p text) returns text
language plpgsql set search_path = pg_catalog as $$
declare v text := lower(btrim(p));
begin
  if v is null or v !~ '^[a-z][a-z0-9_]{2,29}$' or v ~ '^(pg_|agt_)' then
    raise exception using errcode = 'IA001', message = 'invalid username';
  end if;
  return v;
end $$;

create or replace function iam.clean_agent(p text) returns text
language plpgsql set search_path = pg_catalog as $$
declare v text := lower(btrim(p));
begin
  if v is null or v !~ '^[a-z][a-z0-9_]{2,25}$' then
    raise exception using errcode = 'IA001', message = 'invalid agent name';
  end if;
  return 'agt_' || v;
end $$;

create or replace function iam.clean_job(p text) returns text
language plpgsql set search_path = pg_catalog as $$
declare v text := upper(btrim(p));
begin
  if v is null or v !~ '^[A-Z0-9_]{1,30}$' then
    raise exception using errcode = 'IA001', message = 'invalid job code';
  end if;
  return v;
end $$;

create or replace function iam.check_days(p int) returns void
language plpgsql set search_path = pg_catalog as $$
begin
  if p is null or p not between 1 and 90 then
    raise exception using errcode = 'IA001', message = 'valid_days must be between 1 and 90';
  end if;
end $$;

create or replace function iam.roles_for(p_job text, p_type text) returns text[]
language plpgsql set search_path = pg_catalog as $$
declare
  v_type  text;
  v_roles text[];
begin
  select identity_type into v_type from iam.job_code where job_code = p_job;
  if not found then
    raise exception using errcode = 'IA002', message = format('unknown job code %s', p_job);
  end if;
  if v_type <> p_type then
    raise exception using errcode = 'IA006',
      message = format('job code %s is for %s identities, not %s', p_job, v_type, p_type);
  end if;
  select coalesce(array_agg(db_role order by db_role), '{}') into v_roles
    from iam.role_catalog where job_code = p_job;
  return v_roles;
end $$;

create or replace function iam.run_ddl(p_run_id text, p_hr_id text, p_user text,
                                       p_stmt text, p_log_text text)
returns void language plpgsql set search_path = pg_catalog as $$
begin
  execute p_stmt;
  perform iam.log(p_run_id, 'STEP', p_hr_id, p_user, p_log_text);
end $$;

-- Revoke the managed access p_user holds, except roles in p_keep. Only grants this package
-- made are revoked; a catalog role someone granted by hand is reported, not removed.
create or replace function iam.revoke_managed(p_run_id text, p_hr_id text, p_user text,
                                              p_keep text[])
returns void language plpgsql set search_path = pg_catalog as $$
declare r record;
begin
  for r in
    select g.rolname as granted, gr.rolname as grantor
      from pg_auth_members m
      join pg_roles g  on g.oid  = m.roleid
      join pg_roles u  on u.oid  = m.member
      join pg_roles gr on gr.oid = m.grantor
     where u.rolname = p_user
       and (g.rolname = 'iam_connect' or g.rolname in (select db_role from iam.role_catalog))
       and not (g.rolname = any (p_keep))
     order by g.rolname
  loop
    if r.grantor = current_user then
      perform iam.run_ddl(p_run_id, p_hr_id, p_user,
                          format('revoke %I from %I', r.granted, p_user), 'revoke ' || r.granted);
    else
      perform iam.log(p_run_id, 'MANUAL_GRANT', p_hr_id, p_user,
                      format('%s was granted by %s outside this process; left in place for review',
                             r.granted, r.grantor));
    end if;
  end loop;
end $$;

-- End sessions. For a person: their own backends. For an agent: gateway backends that
-- announced the agent in application_name (the session helper always sets it).
create or replace function iam.end_sessions(p_user text, p_agent boolean) returns int
language plpgsql set search_path = pg_catalog as $$
declare
  v_pid int;
  v_n   int := 0;
begin
  -- Pick the sessions first, then signal them one by one. Putting pg_terminate_backend in
  -- the WHERE clause is unsafe: the planner may call it before the filters, on sessions
  -- that do not match.
  for v_pid in
    select pid from pg_stat_activity
     where pid <> pg_backend_pid()
       and case when p_agent then usename = 'mcp_gateway' and application_name = 'agent:' || p_user
                else usename = p_user end
  loop
    if pg_terminate_backend(v_pid) then
      v_n := v_n + 1;
    end if;
  end loop;
  return v_n;
end $$;

create or replace function iam.lock_agent(p_run_id text, p_user text, p_reason text)
returns void language plpgsql set search_path = pg_catalog as $$
begin
  perform iam.log(p_run_id, 'AGENT_LOCK', null, p_user, p_reason);
  if pg_has_role('mcp_gateway', p_user, 'SET') then
    perform iam.run_ddl(p_run_id, null, p_user, format('revoke %I from mcp_gateway', p_user),
                        'remove gateway access');
  end if;
  perform iam.revoke_managed(p_run_id, null, p_user, '{}');
  update iam.managed_user set status = 'TERMINATED', updated_at = now() where username = p_user;
  -- Open gateway sessions are ended by iam.end_terminated_sessions after this commits.
end $$;

-- ---------- the interface the identity governance tool calls ----------
-- Each returns 'OK', 'NOOP' or 'ERROR <sqlstate>: <message>'.

-- Joiner: login role with no password, iam_connect, and the job's roles.
create or replace function iam.provision_user(p_hr_id text, p_username text, p_job_code text,
                                              p_run_id text default null)
returns text language plpgsql security definer set search_path = pg_catalog as $$
declare
  v_hr text; v_user text; v_job text; v_roles text[]; v_row iam.managed_user; r text;
  v_state text; v_msg text;
begin
  begin
    v_hr    := iam.clean_hr_id(p_hr_id);
    v_user  := iam.clean_username(p_username);
    v_job   := iam.clean_job(p_job_code);
    v_roles := iam.roles_for(v_job, 'HUMAN');

    select * into v_row from iam.managed_user where hr_id = v_hr;
    if found then
      if v_row.status = 'ACTIVE' and v_row.username = v_user and v_row.job_code = v_job then
        perform iam.log(p_run_id, 'NOOP', v_hr, v_user, 'already provisioned for ' || v_job);
        return 'NOOP';
      end if;
      raise exception using errcode = 'IA003', message = format(
        'hr_id %s already maps to %s (%s); use change_role or review it as a rehire',
        v_hr, v_row.username, v_row.status);
    end if;
    if exists (select 1 from pg_roles where rolname = v_user) then
      raise exception using errcode = 'IA003',
        message = format('role %s already exists and is not managed here', v_user);
    end if;

    perform iam.log(p_run_id, 'PROVISION', v_hr, v_user, 'job ' || v_job);
    perform iam.run_ddl(p_run_id, v_hr, v_user, format('create role %I login', v_user),
                        'create login role with no password');
    insert into iam.managed_user (username, identity_type, hr_id, job_code, status)
    values (v_user, 'HUMAN', v_hr, v_job, 'ACTIVE');
    perform iam.run_ddl(p_run_id, v_hr, v_user, format('grant iam_connect to %I', v_user),
                        'grant iam_connect');
    foreach r in array v_roles loop
      perform iam.run_ddl(p_run_id, v_hr, v_user, format('grant %I to %I', r, v_user), 'grant ' || r);
    end loop;
    perform iam.log(p_run_id, 'DONE', v_hr, v_user,
                    format('provisioned with %s role(s)', cardinality(v_roles)));
    return 'OK';
  exception when others then
    get stacked diagnostics v_state = returned_sqlstate, v_msg = message_text;
    perform iam.log(p_run_id, 'FAILED', coalesce(v_hr, left(p_hr_id, 20)),
                    coalesce(v_user, left(p_username, 128)), v_state || ' ' || v_msg);
    return 'ERROR ' || v_state || ': ' || v_msg;
  end;
end $$;

-- Mover: grant the new job's roles first, then revoke catalog roles it does not include.
create or replace function iam.change_role(p_hr_id text, p_job_code text, p_run_id text default null)
returns text language plpgsql security definer set search_path = pg_catalog as $$
declare
  v_hr text; v_job text; v_new text[]; v_row iam.managed_user; r text;
  v_state text; v_msg text;
begin
  begin
    v_hr  := iam.clean_hr_id(p_hr_id);
    v_job := iam.clean_job(p_job_code);
    v_new := iam.roles_for(v_job, 'HUMAN');
    select * into v_row from iam.managed_user where hr_id = v_hr;
    if not found then
      raise exception using errcode = 'IA004', message = 'no managed account for hr_id ' || v_hr;
    end if;
    if v_row.status <> 'ACTIVE' then
      raise exception using errcode = 'IA005',
        message = format('account %s is %s', v_row.username, v_row.status);
    end if;
    if v_row.job_code = v_job then
      perform iam.log(p_run_id, 'NOOP', v_hr, v_row.username, 'already in ' || v_job);
      return 'NOOP';
    end if;

    perform iam.log(p_run_id, 'MOVE', v_hr, v_row.username, v_row.job_code || ' -> ' || v_job);
    foreach r in array v_new loop
      if not pg_has_role(v_row.username, r, 'MEMBER') then
        perform iam.run_ddl(p_run_id, v_hr, v_row.username,
                            format('grant %I to %I', r, v_row.username), 'grant ' || r);
      end if;
    end loop;
    perform iam.revoke_managed(p_run_id, v_hr, v_row.username, v_new || 'iam_connect'::text);
    update iam.managed_user set job_code = v_job, updated_at = now() where hr_id = v_hr;
    perform iam.log(p_run_id, 'DONE', v_hr, v_row.username, 'now ' || v_job);
    return 'OK';
  exception when others then
    get stacked diagnostics v_state = returned_sqlstate, v_msg = message_text;
    perform iam.log(p_run_id, 'FAILED', coalesce(v_hr, left(p_hr_id, 20)), v_row.username,
                    v_state || ' ' || v_msg);
    return 'ERROR ' || v_state || ': ' || v_msg;
  end;
end $$;

-- Leaver: NOLOGIN, revoke managed access, lock the person's agents, end open sessions.
create or replace function iam.terminate_user(p_hr_id text, p_run_id text default null)
returns text language plpgsql security definer set search_path = pg_catalog as $$
declare
  v_hr text; v_row iam.managed_user; a record; v_n int;
  v_state text; v_msg text;
begin
  begin
    v_hr := iam.clean_hr_id(p_hr_id);
    select * into v_row from iam.managed_user where hr_id = v_hr;
    if not found then
      raise exception using errcode = 'IA004', message = 'no managed account for hr_id ' || v_hr;
    end if;
    if v_row.status = 'TERMINATED' then
      perform iam.log(p_run_id, 'NOOP', v_hr, v_row.username, 'already terminated');
      return 'NOOP';
    end if;

    perform iam.log(p_run_id, 'TERMINATE', v_hr, v_row.username, 'job ' || v_row.job_code);
    perform iam.run_ddl(p_run_id, v_hr, v_row.username,
                        format('alter role %I nologin', v_row.username), 'block sign-in (NOLOGIN)');
    perform iam.revoke_managed(p_run_id, v_hr, v_row.username, '{}');
    update iam.managed_user set status = 'TERMINATED', updated_at = now() where hr_id = v_hr;

    -- No orphaned agents: anything this person owns stops working with them.
    for a in select username from iam.managed_user
              where identity_type = 'AGENT' and owner_hr_id = v_hr and status = 'ACTIVE'
              order by username loop
      perform iam.lock_agent(p_run_id, a.username, 'owner hr_id ' || v_hr || ' terminated');
    end loop;

    -- NOLOGIN stops new sign-ins; sessions already open are ended last. Ending a session
    -- cannot be rolled back, which is the safe direction if anything above had failed.
    -- A leaver should own nothing: application objects belong to owner roles nobody logs in
    -- as. Anything owned is reported, so an eventual purge runs REASSIGN OWNED first.
    select count(*) into v_n from pg_shdepend d join pg_roles r on r.oid = d.refobjid
     where r.rolname = v_row.username and d.deptype = 'o';
    if v_n > 0 then
      perform iam.log(p_run_id, 'OWNED_OBJECTS', v_hr, v_row.username,
                      v_n || ' object(s) owned; REASSIGN OWNED before any purge');
    end if;

    -- Sessions already open are NOT ended here. This function runs in one transaction, and
    -- NOLOGIN only takes effect when it commits: a session ended now could reconnect through a
    -- connection pool before then. The caller ends them with iam.end_terminated_sessions once
    -- this has committed (run_feed.sh does it straight after).
    perform iam.log(p_run_id, 'DONE', v_hr, v_row.username, 'terminated; sessions end after commit');
    return 'OK';
  exception when others then
    get stacked diagnostics v_state = returned_sqlstate, v_msg = message_text;
    perform iam.log(p_run_id, 'FAILED', coalesce(v_hr, left(p_hr_id, 20)), v_row.username,
                    v_state || ' ' || v_msg);
    return 'ERROR ' || v_state || ': ' || v_msg;
  end;
end $$;

-- Agent joiner: NOLOGIN role agt_<name>, agent-only roles, a named active owner, a 1 to
-- 90 day lifetime, and SET ROLE access for the gateway (without inheriting the privileges).
create or replace function iam.provision_agent(p_agent_name text, p_owner_hr_id text,
                                               p_job_code text, p_valid_days int default 30,
                                               p_run_id text default null)
returns text language plpgsql security definer set search_path = pg_catalog as $$
declare
  v_user text; v_owner text; v_job text; v_roles text[]; v_own iam.managed_user; r text;
  v_state text; v_msg text;
begin
  begin
    v_user  := iam.clean_agent(p_agent_name);
    v_owner := iam.clean_hr_id(p_owner_hr_id);
    v_job   := iam.clean_job(p_job_code);
    v_roles := iam.roles_for(v_job, 'AGENT');
    perform iam.check_days(p_valid_days);

    select * into v_own from iam.managed_user where hr_id = v_owner;
    if not found then
      raise exception using errcode = 'IA004',
        message = format('owner hr_id %s is not a managed person', v_owner);
    end if;
    if v_own.identity_type <> 'HUMAN' or v_own.status <> 'ACTIVE' then
      raise exception using errcode = 'IA005',
        message = format('owner hr_id %s is not an active person', v_owner);
    end if;
    if exists (select 1 from pg_roles where rolname = v_user) then
      raise exception using errcode = 'IA003', message = format('role %s already exists', v_user);
    end if;

    perform iam.log(p_run_id, 'AGENT_PROVISION', null, v_user,
                    format('owner %s, job %s, valid %s day(s)', v_owner, v_job, p_valid_days));
    perform iam.run_ddl(p_run_id, null, v_user, format('create role %I nologin', v_user),
                        'create agent role (NOLOGIN)');
    insert into iam.managed_user (username, identity_type, owner_hr_id, expires_at, job_code, status)
    values (v_user, 'AGENT', v_owner, now() + make_interval(days => p_valid_days), v_job, 'ACTIVE');
    foreach r in array v_roles loop
      perform iam.run_ddl(p_run_id, null, v_user, format('grant %I to %I', r, v_user), 'grant ' || r);
    end loop;
    perform iam.run_ddl(p_run_id, null, v_user,
                        format('grant %I to mcp_gateway with inherit false, set true', v_user),
                        'allow SET ROLE from mcp_gateway (no inherited privileges)');
    perform iam.log(p_run_id, 'DONE', null, v_user,
                    format('agent provisioned with %s role(s)', cardinality(v_roles)));
    return 'OK';
  exception when others then
    get stacked diagnostics v_state = returned_sqlstate, v_msg = message_text;
    perform iam.log(p_run_id, 'FAILED', null, coalesce(v_user, left(p_agent_name, 128)),
                    v_state || ' ' || v_msg);
    return 'ERROR ' || v_state || ': ' || v_msg;
  end;
end $$;

-- Extend an agent's lifetime by up to 90 days from now, while its owner is still active.
-- An agent locked only because it expired comes back with its roles; one retired on request
-- or locked because its owner left needs a new request.
create or replace function iam.renew_agent(p_agent_name text, p_valid_days int default 30,
                                           p_run_id text default null)
returns text language plpgsql security definer set search_path = pg_catalog as $$
declare
  v_user text; v_row iam.managed_user; v_own iam.managed_user; v_roles text[]; r text;
  v_state text; v_msg text;
begin
  begin
    v_user := iam.clean_agent(p_agent_name);
    perform iam.check_days(p_valid_days);
    select * into v_row from iam.managed_user where username = v_user and identity_type = 'AGENT';
    if not found then
      raise exception using errcode = 'IA004', message = 'no managed agent ' || v_user;
    end if;
    select * into v_own from iam.managed_user where hr_id = v_row.owner_hr_id;
    if not found or v_own.status <> 'ACTIVE' then
      raise exception using errcode = 'IA005',
        message = format('owner hr_id %s is not an active person', v_row.owner_hr_id);
    end if;
    if v_row.status = 'TERMINATED' and exists (
         select 1 from iam.audit
          where username = v_user and event_type = 'AGENT_LOCK'
            and detail not like 'expired %' and event_ts > v_row.created_at) then
      raise exception using errcode = 'IA005', message = format(
        'agent %s was locked for a reason other than expiry; submit a new request', v_user);
    end if;

    perform iam.log(p_run_id, 'AGENT_RENEW', null, v_user,
                    format('valid %s more day(s), owner %s', p_valid_days, v_row.owner_hr_id));
    if v_row.status = 'TERMINATED' then
      v_roles := iam.roles_for(v_row.job_code, 'AGENT');
      foreach r in array v_roles loop
        perform iam.run_ddl(p_run_id, null, v_user, format('grant %I to %I', r, v_user), 'grant ' || r);
      end loop;
      perform iam.run_ddl(p_run_id, null, v_user,
                          format('grant %I to mcp_gateway with inherit false, set true', v_user),
                          'allow SET ROLE from mcp_gateway (no inherited privileges)');
    end if;
    update iam.managed_user
       set status = 'ACTIVE', updated_at = now(),
           expires_at = now() + make_interval(days => p_valid_days)
     where username = v_user;
    perform iam.log(p_run_id, 'DONE', null, v_user, 'agent renewed');
    return 'OK';
  exception when others then
    get stacked diagnostics v_state = returned_sqlstate, v_msg = message_text;
    perform iam.log(p_run_id, 'FAILED', null, coalesce(v_user, left(p_agent_name, 128)),
                    v_state || ' ' || v_msg);
    return 'ERROR ' || v_state || ': ' || v_msg;
  end;
end $$;

-- Agent leaver.
create or replace function iam.retire_agent(p_agent_name text, p_run_id text default null)
returns text language plpgsql security definer set search_path = pg_catalog as $$
declare
  v_user text; v_status text; v_state text; v_msg text;
begin
  begin
    v_user := iam.clean_agent(p_agent_name);
    select status into v_status from iam.managed_user where username = v_user and identity_type = 'AGENT';
    if not found then
      raise exception using errcode = 'IA004', message = 'no managed agent ' || v_user;
    end if;
    if v_status = 'TERMINATED' then
      perform iam.log(p_run_id, 'NOOP', null, v_user, 'already retired');
      return 'NOOP';
    end if;
    perform iam.lock_agent(p_run_id, v_user, 'retired on request');
    perform iam.log(p_run_id, 'DONE', null, v_user, 'agent retired');
    return 'OK';
  exception when others then
    get stacked diagnostics v_state = returned_sqlstate, v_msg = message_text;
    perform iam.log(p_run_id, 'FAILED', null, coalesce(v_user, left(p_agent_name, 128)),
                    v_state || ' ' || v_msg);
    return 'ERROR ' || v_state || ': ' || v_msg;
  end;
end $$;

-- Lock every agent past its expiry. Schedule it daily (pg_cron, or cron calling psql).
-- Each agent is handled on its own, so one failure does not leave the others active.
create or replace function iam.expire_agents(p_run_id text default null)
returns text language plpgsql security definer set search_path = pg_catalog as $$
declare
  a record; v_n int := 0; v_failed int := 0; v_msg text;
begin
  for a in select username, expires_at from iam.managed_user
            where identity_type = 'AGENT' and status = 'ACTIVE' and expires_at <= now()
            order by username loop
    begin
      perform iam.lock_agent(p_run_id, a.username,
                             'expired ' || to_char(a.expires_at, 'YYYY-MM-DD HH24:MI'));
      v_n := v_n + 1;
    exception when others then
      get stacked diagnostics v_msg = message_text;
      perform iam.log(p_run_id, 'FAILED', null, a.username, v_msg);
      v_failed := v_failed + 1;
    end;
  end loop;
  perform iam.log(p_run_id, 'EXPIRE_RUN', null, null,
                  format('%s agent(s) locked, %s failed', v_n, v_failed));
  return case when v_failed = 0 then 'OK' else format('ERROR IA011: %s agent(s) failed to lock', v_failed) end;
end $$;

-- Ends open sessions of every managed account already marked TERMINATED: people by their own
-- backends, agents by gateway backends that announced them. Call it in a separate transaction
-- after terminate_user, retire_agent or expire_agents has committed, so NOLOGIN and the revoked
-- grants are already in force and a pooled reconnect is refused. Safe to run at any time.
create or replace function iam.end_terminated_sessions(p_run_id text default null)
returns text language plpgsql security definer set search_path = pg_catalog as $$
declare
  a record; v_n int; v_total int := 0; v_msg text;
begin
  for a in select username, hr_id, identity_type from iam.managed_user
            where status = 'TERMINATED' order by username loop
    begin
      v_n := iam.end_sessions(a.username, a.identity_type = 'AGENT');
      if v_n > 0 then
        perform iam.log(p_run_id, 'SESSIONS_ENDED', a.hr_id, a.username, v_n || ' session(s) ended');
        v_total := v_total + v_n;
      end if;
    exception when others then
      get stacked diagnostics v_msg = message_text;
      perform iam.log(p_run_id, 'FAILED', a.hr_id, a.username, 'ending sessions: ' || v_msg);
      return 'ERROR IA012: ' || v_msg;
    end;
  end loop;
  return 'OK ' || v_total || ' session(s) ended';
end $$;

-- ---------- access ----------
-- Functions are executable by PUBLIC by default; take that away, then grant only the interface.
revoke all on all functions in schema iam from public;
revoke all on all tables in schema iam from public;
grant usage on schema iam to sailpoint_svc;
grant execute on function
  iam.provision_user(text, text, text, text),
  iam.change_role(text, text, text),
  iam.terminate_user(text, text),
  iam.provision_agent(text, text, text, int, text),
  iam.renew_agent(text, int, text),
  iam.retire_agent(text, text),
  iam.expire_agents(text),
  iam.end_terminated_sessions(text)
  to sailpoint_svc;

reset role;
