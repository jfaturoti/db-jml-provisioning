-- 02_objects.sql: role catalog, managed account register, audit table and demo roles.
-- Run once as IAM_ADMIN.
whenever sqlerror exit failure rollback

-- Roles are created by IAM_ADMIN, so it holds them WITH ADMIN OPTION and can grant
-- and revoke them without GRANT ANY ROLE.
create role claims_read;
create role claims_write;
create role member_read;
create role billing_read;
create role reporting_read;

-- Job codes, each for people (HUMAN) or for AI agents (AGENT), never both.
create table iam_job_code (
  job_code      varchar2(30) primary key
                constraint iam_job_code_ck check (regexp_like(job_code, '^[A-Z0-9_]{1,30}$')),
  identity_type varchar2(5)  not null
                constraint iam_job_code_type_ck check (identity_type in ('HUMAN', 'AGENT'))
);

-- Which database roles each job code receives. Only roles listed here are ever
-- granted or revoked by the package.
create table iam_role_catalog (
  job_code varchar2(30)  not null constraint iam_role_catalog_job_fk references iam_job_code,
  db_role  varchar2(128) not null,
  constraint iam_role_catalog_pk primary key (job_code, db_role),
  constraint iam_role_catalog_role_ck check (regexp_like(db_role, '^[A-Z][A-Z0-9_]{0,127}$'))
);

-- Accounts this process owns. The package refuses to touch any account not listed here.
-- People are keyed by HR id. Agents have no HR id, but must have an owner and an expiry.
create table iam_managed_user (
  username      varchar2(128) primary key,
  identity_type varchar2(5)   not null,
  hr_id         varchar2(20)  constraint iam_managed_user_hr_uk unique,
  owner_hr_id   varchar2(20),
  expires_at    timestamp,
  job_code      varchar2(30)  not null constraint iam_managed_user_job_fk references iam_job_code,
  status        varchar2(12)  not null
                constraint iam_managed_user_status_ck check (status in ('ACTIVE', 'TERMINATED', 'FAILED')),
  created_at    timestamp default systimestamp not null,
  updated_at    timestamp default systimestamp not null,
  constraint iam_managed_user_type_ck check (
       (identity_type = 'HUMAN' and hr_id is not null and owner_hr_id is null and expires_at is null)
    or (identity_type = 'AGENT' and hr_id is null and owner_hr_id is not null and expires_at is not null))
);

-- One row per request, step and outcome, written even when the request fails.
create table iam_audit (
  audit_id   number generated always as identity primary key,
  event_ts   timestamp default systimestamp not null,
  run_id     varchar2(64),
  event_type varchar2(20)  not null,
  hr_id      varchar2(20),
  username   varchar2(128),
  detail     varchar2(4000),
  db_user    varchar2(128) default sys_context('USERENV', 'SESSION_USER') not null,
  os_user    varchar2(128) default sys_context('USERENV', 'OS_USER')
);

create or replace trigger iam_audit_append_only
  before update or delete on iam_audit
begin
  raise_application_error(-20010, 'iam_audit is append-only');
end;
/

insert into iam_job_code values ('CLAIMS_ANALYST',       'HUMAN');
insert into iam_job_code values ('CLAIMS_PROCESSOR',     'HUMAN');
insert into iam_job_code values ('BILLING_SPECIALIST',   'HUMAN');
insert into iam_job_code values ('DATA_ANALYST',         'HUMAN');
insert into iam_job_code values ('AGENT_REPORTING_READ', 'AGENT');

insert into iam_role_catalog values ('CLAIMS_ANALYST',     'CLAIMS_READ');
insert into iam_role_catalog values ('CLAIMS_ANALYST',     'REPORTING_READ');
insert into iam_role_catalog values ('CLAIMS_PROCESSOR',   'CLAIMS_READ');
insert into iam_role_catalog values ('CLAIMS_PROCESSOR',   'CLAIMS_WRITE');
insert into iam_role_catalog values ('BILLING_SPECIALIST', 'BILLING_READ');
insert into iam_role_catalog values ('BILLING_SPECIALIST', 'MEMBER_READ');
insert into iam_role_catalog values ('DATA_ANALYST',       'REPORTING_READ');
-- Agents get read-only reporting access and nothing that touches claims or members.
insert into iam_role_catalog values ('AGENT_REPORTING_READ', 'REPORTING_READ');
commit;

-- The session-control procedure checks this table before ending any session.
grant select on iam_managed_user to iam_ops;
