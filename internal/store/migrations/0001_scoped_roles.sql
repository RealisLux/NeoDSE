-- Controller database with scoped roles, display groups and TOTP enrollments (NDSG).
PRAGMA application_id = 0x4e445347;

CREATE TABLE tenants(
    id TEXT PRIMARY KEY CHECK(length(id)=32),
    name TEXT NOT NULL UNIQUE CHECK(length(name) BETWEEN 1 AND 128),
    description TEXT NOT NULL DEFAULT '' CHECK(length(description)<=1024),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
) STRICT;

CREATE TABLE agent_credentials(
    tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    agent_id TEXT PRIMARY KEY CHECK(length(agent_id) BETWEEN 1 AND 128),
    assigned_name TEXT NOT NULL DEFAULT '' CHECK(length(assigned_name)<=32),
    key_fingerprint TEXT NOT NULL UNIQUE CHECK(length(key_fingerprint) = 64),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(tenant_id,agent_id)
) STRICT;

-- A NULL default has never been published. JSON null explicitly removes a schedule.
CREATE TABLE display_groups(
    tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    id TEXT NOT NULL CHECK(length(id)=32),
    name TEXT NOT NULL COLLATE NOCASE CHECK(length(name) BETWEEN 1 AND 128),
    revision INTEGER NOT NULL DEFAULT 1 CHECK(revision>0),
    content TEXT CHECK(content IS NULL OR json_valid(content)),
    schedule TEXT CHECK(schedule IS NULL OR json_valid(schedule)),
    PRIMARY KEY(tenant_id,id),
    UNIQUE(tenant_id,name)
) STRICT;

CREATE TABLE group_members(
    tenant_id TEXT NOT NULL,
    group_id TEXT NOT NULL,
    agent_id TEXT PRIMARY KEY,
    FOREIGN KEY(tenant_id,group_id) REFERENCES display_groups(tenant_id,id) ON DELETE CASCADE,
    FOREIGN KEY(tenant_id,agent_id) REFERENCES agent_credentials(tenant_id,agent_id) ON DELETE CASCADE
) STRICT;
CREATE INDEX group_membership ON group_members(tenant_id,group_id);
CREATE TRIGGER group_join AFTER INSERT ON group_members BEGIN
    UPDATE display_groups SET revision=revision+1 WHERE tenant_id=NEW.tenant_id AND id=NEW.group_id;
END;
CREATE TRIGGER group_leave AFTER DELETE ON group_members BEGIN
    UPDATE display_groups SET revision=revision+1 WHERE tenant_id=OLD.tenant_id AND id=OLD.group_id;
END;

CREATE TABLE desired_states(
    agent_id TEXT PRIMARY KEY,
    generation TEXT NOT NULL CHECK(length(generation) = 32),
    revision INTEGER NOT NULL CHECK(revision > 0),
    content_mode TEXT NOT NULL CHECK(content_mode IN ('default', 'playlist')),
    interval_seconds INTEGER NOT NULL DEFAULT 0 CHECK(interval_seconds BETWEEN 0 AND 86400),
    start_at INTEGER NOT NULL DEFAULT 0 CHECK(start_at BETWEEN 0 AND 4102444800),
    updated_at TEXT NOT NULL,
    FOREIGN KEY(agent_id) REFERENCES agent_credentials(agent_id) ON DELETE CASCADE
) STRICT;

CREATE TABLE desired_playlist_items(
    agent_id TEXT NOT NULL,
    position INTEGER NOT NULL CHECK(position >= 0 AND position < 6),
    url TEXT NOT NULL CHECK(length(url) BETWEEN 1 AND 8192),
    -- Zero inherits the playlist interval.
    duration_seconds INTEGER NOT NULL CHECK(duration_seconds = 0 OR duration_seconds BETWEEN 5 AND 86400),
    PRIMARY KEY(agent_id, position),
    FOREIGN KEY(agent_id) REFERENCES desired_states(agent_id) ON DELETE CASCADE
) STRICT;

CREATE TABLE desired_proxy_items(
    agent_id TEXT NOT NULL,
    position INTEGER NOT NULL CHECK(position >= 0 AND position < 128),
    url TEXT NOT NULL CHECK(length(url) BETWEEN 1 AND 8192),
    PRIMARY KEY(agent_id, position),
    FOREIGN KEY(agent_id) REFERENCES desired_states(agent_id) ON DELETE CASCADE
) STRICT;

CREATE TABLE proxy_policies(
    agent_id TEXT NOT NULL,
    target TEXT NOT NULL,
    PRIMARY KEY(agent_id, target),
    FOREIGN KEY(agent_id) REFERENCES agent_credentials(agent_id) ON DELETE CASCADE
) STRICT;

CREATE TABLE service_accounts(
    id TEXT PRIMARY KEY CHECK(length(id) BETWEEN 1 AND 128),
    name TEXT NOT NULL UNIQUE CHECK(length(name) BETWEEN 1 AND 128),
    description TEXT NOT NULL DEFAULT '' CHECK(length(description) <= 1024),
    controller_admin INTEGER NOT NULL DEFAULT 0 CHECK(controller_admin IN (0, 1)),
    local INTEGER NOT NULL DEFAULT 0 CHECK(local IN (0,1)),
    token_id TEXT UNIQUE CHECK(length(token_id) = 32),
    token_hash BLOB CHECK(length(token_hash) = 32),
    local_version TEXT UNIQUE CHECK(length(local_version) = 32),
    setup_hash BLOB CHECK(length(setup_hash) = 32),
    setup_until INTEGER,
    password_hash BLOB CHECK(length(password_hash) = 48),
    expires_at TEXT,
    disabled INTEGER NOT NULL DEFAULT 0 CHECK(disabled IN (0, 1)),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    last_used_at TEXT,
    CHECK ((local=0 AND token_id IS NOT NULL AND token_hash IS NOT NULL
              AND local_version IS NULL AND password_hash IS NULL AND setup_hash IS NULL AND setup_until IS NULL)
        OR (local=1 AND token_id IS NULL AND token_hash IS NULL AND local_version IS NOT NULL
              AND ((password_hash IS NULL AND setup_hash IS NOT NULL AND setup_until IS NOT NULL)
                OR (password_hash IS NOT NULL AND setup_hash IS NULL AND setup_until IS NULL)))),
    CHECK (last_used_at IS (strftime('%FT%T', substr(last_used_at,1,19), '+0 seconds') || printf('.%09uZ', substr(last_used_at,21,9))))
) STRICT;

-- Directory identities have no service_accounts row. Both kinds use immutable IDs.
CREATE TABLE totp (
    account_id TEXT PRIMARY KEY,
    sealed BLOB NOT NULL CHECK(length(sealed) > 0),
    last_step INTEGER NOT NULL
) STRICT;

CREATE TRIGGER delete_local_totp AFTER DELETE ON service_accounts
BEGIN
    DELETE FROM totp WHERE account_id = OLD.id;
END;

CREATE TRIGGER retire_local_totp AFTER UPDATE OF local ON service_accounts
WHEN OLD.local = 1 AND NEW.local = 0
BEGIN
    DELETE FROM totp WHERE account_id = OLD.id;
END;

CREATE TABLE service_account_tenant_roles(
    service_account_id TEXT NOT NULL REFERENCES service_accounts(id) ON DELETE CASCADE,
    tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    role TEXT NOT NULL CHECK(role IN ('tenant_admin','viewer','content_manager','alert_operator','cec_manager','system_operator','schedule_manager')),
    PRIMARY KEY(service_account_id,tenant_id,role)
) STRICT;

CREATE INDEX tenant_members ON service_account_tenant_roles(tenant_id,service_account_id);

CREATE TABLE schedules(
    tenant_id TEXT NOT NULL,
    id TEXT PRIMARY KEY CHECK(length(id) BETWEEN 1 AND 128),
    agent_id TEXT NOT NULL UNIQUE,
    days TEXT NOT NULL CHECK(length(days) BETWEEN 1 AND 128),
    power_on TEXT NOT NULL,
    power_off TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1 CHECK(enabled IN (0, 1)),
    reminder_enabled INTEGER NOT NULL CHECK(reminder_enabled IN (0, 1)),
    last_on_occurrence TEXT,
    last_off_occurrence TEXT,
    last_warning_occurrence TEXT,
    FOREIGN KEY(tenant_id,agent_id) REFERENCES agent_credentials(tenant_id,agent_id) ON DELETE CASCADE
) STRICT;

CREATE TABLE agent_status(
    agent_id TEXT PRIMARY KEY,
    friendly_name TEXT NOT NULL DEFAULT '' CHECK(length(friendly_name) <= 32 AND instr(friendly_name, char(0)) = 0),
    protocol INTEGER NOT NULL,
    hostname TEXT NOT NULL,
    version TEXT NOT NULL,
    status TEXT NOT NULL,
    started_at TEXT NOT NULL,
    uptime_seconds INTEGER NOT NULL,
    last_event_id TEXT NOT NULL DEFAULT '',
    cec_enabled INTEGER NOT NULL DEFAULT 0 CHECK(cec_enabled IN (0,1)),
    cec_power_status TEXT NOT NULL DEFAULT 'unknown',
    cec_output TEXT NOT NULL DEFAULT '' CHECK(length(cec_output) <= 768 AND instr(cec_output, char(0)) = 0),
    cec_checked_at TEXT NOT NULL DEFAULT '',
    reported_at TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    FOREIGN KEY(agent_id) REFERENCES agent_credentials(agent_id) ON DELETE CASCADE
) STRICT;

CREATE TABLE command_events(
    tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    event_id TEXT PRIMARY KEY CHECK(length(event_id) BETWEEN 1 AND 128),
    source TEXT NOT NULL CHECK(length(source) BETWEEN 1 AND 128),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(tenant_id,event_id),
    CHECK (created_at IS (strftime('%FT%T', substr(created_at,1,19), '+0 seconds') || printf('.%09uZ', substr(created_at,21,9))))
) STRICT;

CREATE INDEX command_events_retention ON command_events(created_at, event_id);

CREATE TABLE event_targets(
    tenant_id TEXT NOT NULL,
    event_id TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    delivery_status TEXT NOT NULL DEFAULT 'queued' CHECK(delivery_status IN ('queued','uncertain','received','accepted','completed','failed','expired','unsupported','rejected')),
    delivery_reason TEXT NOT NULL DEFAULT '' CHECK(length(delivery_reason)<=128),
    desired_generation TEXT CHECK(desired_generation IS NULL OR length(desired_generation) = 32),
    desired_revision INTEGER CHECK(desired_revision IS NULL OR desired_revision > 0),
    PRIMARY KEY(event_id, agent_id),
    FOREIGN KEY(tenant_id,event_id) REFERENCES command_events(tenant_id,event_id) ON DELETE CASCADE,
    FOREIGN KEY(tenant_id,agent_id) REFERENCES agent_credentials(tenant_id,agent_id) ON DELETE CASCADE
) STRICT;

CREATE INDEX event_targets_unresolved_desired ON event_targets(agent_id, desired_revision)
    WHERE desired_revision IS NOT NULL AND delivery_status IN ('queued','uncertain','received');

CREATE TABLE command_receipts(
    id INTEGER PRIMARY KEY,
    event_id TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('received','accepted','completed','failed','expired','unsupported')),
    operation TEXT NOT NULL CHECK(operation IN ('desired_state','display','display_volume','sound','serial','banner','border','reload','restart','reboot','shutdown')),
    error TEXT NOT NULL DEFAULT '' CHECK(length(error) <= 1024 AND instr(error, char(0)) = 0),
    details TEXT NOT NULL DEFAULT '' CHECK(length(details) <= 768 AND instr(details, char(0)) = 0),
    value TEXT NOT NULL DEFAULT '' CHECK(length(value) <= 32 AND instr(value, char(0)) = 0),
    reported_at TEXT NOT NULL,
    FOREIGN KEY(event_id, agent_id) REFERENCES event_targets(event_id, agent_id) ON DELETE CASCADE
) STRICT;

CREATE INDEX command_receipts_event ON command_receipts(event_id, id);

CREATE TABLE pending_deliveries(
    event_id TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    command_type TEXT NOT NULL CHECK(command_type IN ('display','display_volume','sound','serial','banner','border','reload','restart','reboot','shutdown')),
    command_json TEXT NOT NULL CHECK(
        length(CAST(command_json AS BLOB)) BETWEEN 2 AND 32768
        AND json_valid(command_json)
        AND json_type(command_json) = 'object'
        AND json_extract(command_json, '$.type') = command_type
    ),
    expires_at TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY(event_id, agent_id),
    FOREIGN KEY(event_id, agent_id) REFERENCES event_targets(event_id, agent_id) ON DELETE CASCADE,
    CHECK (created_at IS (strftime('%FT%T', substr(created_at,1,19), '+0 seconds') || printf('.%09uZ', substr(created_at,21,9))) AND
           expires_at IS (strftime('%FT%T', substr(expires_at,1,19), '+0 seconds') || printf('.%09uZ', substr(expires_at,21,9))))
) STRICT;

CREATE INDEX pending_deliveries_agent_created ON pending_deliveries(agent_id, created_at, event_id);

CREATE INDEX pending_deliveries_expiry ON pending_deliveries(expires_at);

-- No tenant or display authority exists until a tenant administrator approves the key.
CREATE TABLE pending_pairings(
    key_fingerprint TEXT PRIMARY KEY CHECK(length(key_fingerprint)=64),
    request_id TEXT NOT NULL UNIQUE CHECK(length(request_id)=32),
    code_digest BLOB NOT NULL UNIQUE CHECK(length(code_digest)=32),
    hostname TEXT NOT NULL CHECK(length(hostname) BETWEEN 1 AND 255),
    version TEXT NOT NULL CHECK(length(version) BETWEEN 1 AND 128),
    friendly_name TEXT NOT NULL CHECK(length(friendly_name)<=32),
    expires_at INTEGER NOT NULL
) STRICT;
CREATE INDEX pending_pairings_expiry ON pending_pairings(expires_at);

-- Tenant defaults and sparse overrides belong to logical displays, not keys.
CREATE TABLE display_settings (
    tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    agent_id TEXT,
    overrides TEXT NOT NULL CHECK(json_valid(overrides)),
    version TEXT NOT NULL,
    FOREIGN KEY(tenant_id,agent_id) REFERENCES agent_credentials(tenant_id,agent_id) ON DELETE CASCADE
) STRICT;
CREATE UNIQUE INDEX settings_scope ON display_settings(tenant_id,coalesce(agent_id,''));

CREATE TABLE sounds (
    tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    digest TEXT NOT NULL CHECK(length(digest)=64),
    name TEXT NOT NULL,
    wav BLOB NOT NULL CHECK(length(wav) BETWEEN 46 AND 1768096),
    PRIMARY KEY(tenant_id,digest),
    UNIQUE(tenant_id,name)
) STRICT;
