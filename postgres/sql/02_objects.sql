-- 02_objects.sql: roles, catalog, managed account register and audit table.
-- Run once as the same superuser, after 01_setup.sql. Objects are owned by iam_admin.
\set ON_ERROR_STOP on
\set QUIET on
set role iam_admin;

-- Membership in iam_connect is what lets a person connect. Catalog roles carry access.
-- iam_admin creates them, so it holds ADMIN OPTION on each.
create role iam_connect nologin;
create role claims_read nologin;
create role claims_write nologin;
create role member_read nologin;
create role billing_read nologin;
create role reporting_read nologin;

-- Job codes, each for people (HUMAN) or for AI agents (AGENT), never both.
create table iam.job_code (
  job_code      text primary key check (job_code ~ '^[A-Z0-9_]{1,30}$'),
  identity_type text not null check (identity_type in ('HUMAN', 'AGENT'))
);

-- Which roles each job code receives. Only these roles are granted or revoked.
create table iam.role_catalog (
  job_code text not null references iam.job_code,
  db_role  text not null check (db_role ~ '^[a-z][a-z0-9_]{0,62}$'),
  primary key (job_code, db_role)
);

-- Accounts this process owns. People are keyed by HR id; agents have an owner and expiry.
create table iam.managed_user (
  username      text primary key,
  identity_type text not null,
  hr_id         text unique,
  owner_hr_id   text,
  expires_at    timestamptz,
  job_code      text not null references iam.job_code,
  status        text not null check (status in ('ACTIVE', 'TERMINATED')),
  created_at    timestamptz not null default now(),
  updated_at    timestamptz not null default now(),
  check ((identity_type = 'HUMAN' and hr_id is not null and owner_hr_id is null and expires_at is null)
      or (identity_type = 'AGENT' and hr_id is null and owner_hr_id is not null and expires_at is not null))
);

-- One row per request, step and outcome. db_user is the account that called the package.
create table iam.audit (
  audit_id   bigint generated always as identity primary key,
  event_ts   timestamptz not null default clock_timestamp(),
  run_id     text,
  event_type text not null,
  hr_id      text,
  username   text,
  detail     text,
  db_user    text not null default session_user,
  client_ip  inet default inet_client_addr()
);

create function iam.audit_append_only() returns trigger
language plpgsql set search_path = pg_catalog as $$
begin
  raise exception using errcode = 'IA010', message = 'iam.audit is append-only';
end $$;

create trigger audit_no_update_delete before update or delete on iam.audit
  for each row execute function iam.audit_append_only();
create trigger audit_no_truncate before truncate on iam.audit
  for each statement execute function iam.audit_append_only();

insert into iam.job_code values
  ('CLAIMS_ANALYST', 'HUMAN'), ('CLAIMS_PROCESSOR', 'HUMAN'), ('BILLING_SPECIALIST', 'HUMAN'),
  ('DATA_ANALYST', 'HUMAN'), ('AGENT_REPORTING_READ', 'AGENT');

insert into iam.role_catalog values
  ('CLAIMS_ANALYST', 'claims_read'), ('CLAIMS_ANALYST', 'reporting_read'),
  ('CLAIMS_PROCESSOR', 'claims_read'), ('CLAIMS_PROCESSOR', 'claims_write'),
  ('BILLING_SPECIALIST', 'billing_read'), ('BILLING_SPECIALIST', 'member_read'),
  ('DATA_ANALYST', 'reporting_read'),
  -- Agents get read-only reporting access and nothing that touches claims or members.
  ('AGENT_REPORTING_READ', 'reporting_read');

reset role;
select format('grant connect on database %I to iam_connect', current_database()) \gexec
