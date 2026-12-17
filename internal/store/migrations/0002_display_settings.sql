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
    wav BLOB NOT NULL CHECK(length(wav) BETWEEN 46 AND 445096),
    PRIMARY KEY(tenant_id,digest),
    UNIQUE(tenant_id,name)
) STRICT;
