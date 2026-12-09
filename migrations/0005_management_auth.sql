CREATE TABLE management_users (
    id BLOB PRIMARY KEY NOT NULL CHECK(length(id) = 16),
    login TEXT NOT NULL UNIQUE CHECK(length(login) BETWEEN 1 AND 64 AND login NOT GLOB '*[^a-z0-9._-]*'),
    role TEXT NOT NULL CHECK(role IN ('owner', 'admin', 'operator')),
    enabled INTEGER NOT NULL CHECK(enabled IN (0, 1)),
    password_hash TEXT NOT NULL CHECK(length(password_hash) BETWEEN 1 AND 256),
    factor_ref BLOB NOT NULL UNIQUE REFERENCES encrypted_secrets(id),
    last_totp_step INTEGER NOT NULL CHECK(last_totp_step >= 0)
) STRICT;

CREATE TABLE management_setup (
    singleton INTEGER PRIMARY KEY CHECK(singleton = 1),
    completed_at INTEGER NOT NULL CHECK(completed_at > 0)
) STRICT;

CREATE TRIGGER management_keep_last_owner_on_update
BEFORE UPDATE OF role, enabled ON management_users
WHEN OLD.role = 'owner' AND OLD.enabled = 1 AND (NEW.role <> 'owner' OR NEW.enabled <> 1)
    AND NOT EXISTS (SELECT 1 FROM management_users WHERE role = 'owner' AND enabled = 1 AND id <> OLD.id)
BEGIN
    SELECT RAISE(ABORT, 'last active owner');
END;

CREATE TRIGGER management_keep_last_owner_on_delete
BEFORE DELETE ON management_users
WHEN OLD.role = 'owner' AND OLD.enabled = 1
    AND NOT EXISTS (SELECT 1 FROM management_users WHERE role = 'owner' AND enabled = 1 AND id <> OLD.id)
BEGIN
    SELECT RAISE(ABORT, 'last active owner');
END;

CREATE TABLE management_recovery (
    user_id BLOB NOT NULL REFERENCES management_users(id) ON DELETE CASCADE,
    digest BLOB NOT NULL CHECK(length(digest) = 32),
    PRIMARY KEY (user_id, digest)
) STRICT;

CREATE TABLE management_sessions (
    digest BLOB PRIMARY KEY NOT NULL CHECK(length(digest) = 32),
    user_id BLOB NOT NULL REFERENCES management_users(id) ON DELETE CASCADE,
    instance BLOB NOT NULL CHECK(length(instance) = 32),
    csrf_digest BLOB NOT NULL CHECK(length(csrf_digest) = 32),
    created_at INTEGER NOT NULL CHECK(created_at > 0),
    seen_at INTEGER NOT NULL CHECK(seen_at >= created_at)
) STRICT;

CREATE INDEX management_sessions_user ON management_sessions(user_id);

CREATE TABLE management_invites (
    digest BLOB PRIMARY KEY NOT NULL CHECK(length(digest) = 32),
    login TEXT NOT NULL UNIQUE CHECK(length(login) BETWEEN 1 AND 64 AND login NOT GLOB '*[^a-z0-9._-]*'),
    role TEXT NOT NULL CHECK(role IN ('owner', 'admin', 'operator')),
    issued_by BLOB NOT NULL REFERENCES management_users(id) ON DELETE CASCADE,
    issued_at INTEGER NOT NULL CHECK(issued_at > 0)
) STRICT;

CREATE TABLE management_audit (
    id INTEGER PRIMARY KEY,
    action TEXT NOT NULL,
    actor BLOB NOT NULL CHECK(length(actor) = 16),
    target BLOB CHECK(length(target) = 16),
    at INTEGER NOT NULL CHECK(at > 0)
) STRICT;
