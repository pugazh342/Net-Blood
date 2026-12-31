-- Net-Blood Enterprise control plane: PostgreSQL 15+ schema with tenant RLS.
--
-- Application role `netblood_app` is NOT a superuser and cannot bypass RLS.
-- Every transaction handling tenant data must execute:
--     SET LOCAL app.tenant_id = '<tenant-id>';
-- cross-tenant platform operations run in a privileged migration/admin role.

CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE ROLE netblood_app NOLOGIN NOBYPASSRLS;
CREATE ROLE netblood_migrator NOLOGIN BYPASSRLS;

CREATE TABLE IF NOT EXISTS schema_migrations (
    version INTEGER PRIMARY KEY,
    applied_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS ent_tenants (
    id TEXT PRIMARY KEY CHECK (id ~ '^[A-Za-z0-9_-]{1,64}$'),
    name TEXT NOT NULL,
    plan TEXT NOT NULL DEFAULT 'enterprise',
    status TEXT NOT NULL DEFAULT 'active',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS ent_users (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL REFERENCES ent_tenants(id),
    email TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS ent_roles (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL REFERENCES ent_tenants(id),
    user_id TEXT NOT NULL REFERENCES ent_users(id),
    role TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, user_id, role)
);

CREATE TABLE IF NOT EXISTS ent_api_keys (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL REFERENCES ent_tenants(id),
    name TEXT NOT NULL,
    key_hash TEXT NOT NULL UNIQUE,
    scopes_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    status TEXT NOT NULL DEFAULT 'active',
    platform BOOLEAN NOT NULL DEFAULT false,
    expires_at TIMESTAMPTZ,
    last_used_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS ent_sensor_groups (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL REFERENCES ent_tenants(id),
    name TEXT NOT NULL,
    topology TEXT NOT NULL DEFAULT 'passive' CHECK (topology IN ('passive','inline','hybrid')),
    inline BOOLEAN NOT NULL DEFAULT false,
    fail_policy TEXT NOT NULL DEFAULT 'open' CHECK (fail_policy IN ('open','closed')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS ent_sensors (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL REFERENCES ent_tenants(id),
    group_id TEXT REFERENCES ent_sensor_groups(id),
    name TEXT NOT NULL,
    os TEXT NOT NULL DEFAULT 'unknown',
    version TEXT NOT NULL DEFAULT 'unknown',
    mode TEXT NOT NULL DEFAULT 'ids',
    status TEXT NOT NULL DEFAULT 'enrolled',
    config_hash TEXT NOT NULL DEFAULT '',
    enrollment_token_hash TEXT NOT NULL,
    mtls_cert_serial TEXT,
    last_seen_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS ent_commands (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL REFERENCES ent_tenants(id),
    sensor_id TEXT NOT NULL REFERENCES ent_sensors(id),
    kind TEXT NOT NULL,
    payload_json JSONB NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    ack_json JSONB,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    completed_at TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS ent_integrations (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL REFERENCES ent_tenants(id),
    kind TEXT NOT NULL CHECK (kind IN ('syslog','cef','webhook','splunk_hec','json_file')),
    name TEXT NOT NULL,
    config_json JSONB NOT NULL,
    status TEXT NOT NULL DEFAULT 'disabled',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS ent_reports (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL REFERENCES ent_tenants(id),
    name TEXT NOT NULL,
    schedule TEXT NOT NULL,
    format TEXT NOT NULL CHECK (format IN ('csv','json')),
    recipients_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    filters_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS ent_audit (
    seq BIGSERIAL PRIMARY KEY,
    tenant_id TEXT NOT NULL REFERENCES ent_tenants(id),
    ts TIMESTAMPTZ NOT NULL DEFAULT now(),
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    resource TEXT NOT NULL DEFAULT '',
    result TEXT NOT NULL DEFAULT 'ok',
    detail TEXT NOT NULL DEFAULT '',
    prev_hash TEXT NOT NULL,
    hash TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS ent_event_log (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL REFERENCES ent_tenants(id),
    ts TIMESTAMPTZ NOT NULL DEFAULT now(),
    event_type TEXT NOT NULL,
    producer TEXT NOT NULL,
    trace_id TEXT NOT NULL DEFAULT '',
    data JSONB NOT NULL
);

CREATE TABLE IF NOT EXISTS ent_counters (
    tenant_id TEXT NOT NULL REFERENCES ent_tenants(id),
    name TEXT NOT NULL,
    value BIGINT NOT NULL DEFAULT 0,
    PRIMARY KEY (tenant_id, name)
);

CREATE INDEX IF NOT EXISTS idx_ent_users_tenant ON ent_users(tenant_id);
CREATE INDEX IF NOT EXISTS idx_ent_roles_tenant ON ent_roles(tenant_id);
CREATE INDEX IF NOT EXISTS idx_ent_api_keys_tenant ON ent_api_keys(tenant_id);
CREATE INDEX IF NOT EXISTS idx_ent_sensor_groups_tenant ON ent_sensor_groups(tenant_id);
CREATE INDEX IF NOT EXISTS idx_ent_sensors_tenant ON ent_sensors(tenant_id, status);
CREATE INDEX IF NOT EXISTS idx_ent_commands_tenant ON ent_commands(tenant_id, sensor_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_ent_integrations_tenant ON ent_integrations(tenant_id);
CREATE INDEX IF NOT EXISTS idx_ent_reports_tenant ON ent_reports(tenant_id);
CREATE INDEX IF NOT EXISTS idx_ent_audit_tenant ON ent_audit(tenant_id, seq);
CREATE INDEX IF NOT EXISTS idx_ent_event_log_tenant ON ent_event_log(tenant_id, ts DESC);

-- Row-Level Security: every tenant-owned table is bounded to app.tenant_id.
DO $$
DECLARE
    tbl TEXT;
BEGIN
    FOREACH tbl IN ARRAY ARRAY[
        'ent_users','ent_roles','ent_api_keys','ent_sensor_groups','ent_sensors',
        'ent_commands','ent_integrations','ent_reports','ent_audit','ent_event_log','ent_counters'
    ] LOOP
        EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', tbl);
        EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', tbl);
        EXECUTE format(
            'CREATE POLICY tenant_isolation ON %I USING (tenant_id = current_setting(''app.tenant_id'', true)) '
            || 'WITH CHECK (tenant_id = current_setting(''app.tenant_id'', true))', tbl
        );
        EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON %I TO netblood_app', tbl);
    END LOOP;
END $$;

GRANT USAGE, SELECT ON SEQUENCE ent_audit_seq TO netblood_app;
GRANT SELECT ON ent_tenants TO netblood_app;
INSERT INTO schema_migrations(version) VALUES (1) ON CONFLICT DO NOTHING;
