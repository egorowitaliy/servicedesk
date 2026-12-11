-- Final 0.9.4 schema, derived from the verified fourteen-migration chain.
-- Only for new databases; existing databases use the transactional history transition.

CREATE TABLE users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,

    login TEXT NOT NULL COLLATE NOCASE UNIQUE
        CHECK (length(login) BETWEEN 3 AND 64)
        CHECK (login NOT GLOB '*[^a-zA-Z0-9._-]*'),

    password_hash TEXT NOT NULL
        CHECK (length(password_hash) > 0),

    full_name TEXT NOT NULL
        CHECK (length(trim(full_name)) BETWEEN 1 AND 200),

    role TEXT NOT NULL DEFAULT 'user'
        CHECK (role IN ('user', 'operator', 'admin')),

    department TEXT NOT NULL DEFAULT '',
    office TEXT NOT NULL DEFAULT '',
    phone TEXT NOT NULL DEFAULT '',
    email TEXT NOT NULL DEFAULT '',

    theme TEXT NOT NULL DEFAULT 'system'
        CHECK (theme IN ('system', 'light', 'dark')),

    is_active INTEGER NOT NULL DEFAULT 1
        CHECK (is_active IN (0, 1)),

    must_change_password INTEGER NOT NULL DEFAULT 0
        CHECK (must_change_password IN (0, 1)),

    auth_version INTEGER NOT NULL DEFAULT 1
        CHECK (auth_version >= 1),

    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    last_login_at INTEGER
) STRICT;

CREATE TABLE settings (
    key TEXT PRIMARY KEY NOT NULL
        CHECK (length(key) BETWEEN 1 AND 128),

    value_json TEXT NOT NULL,

    updated_at INTEGER NOT NULL,

    updated_by INTEGER
        REFERENCES users(id)
        ON DELETE RESTRICT
) STRICT;

CREATE TABLE login_ip_limits (
    ip TEXT PRIMARY KEY NOT NULL
        CHECK (length(ip) BETWEEN 1 AND 45),

    failures INTEGER NOT NULL
        CHECK (failures >= 1),

    window_started_at INTEGER NOT NULL,

    blocked_until INTEGER NOT NULL DEFAULT 0
        CHECK (blocked_until >= 0),

    updated_at INTEGER NOT NULL
) STRICT;

CREATE TABLE login_account_limits (
    login_key TEXT PRIMARY KEY NOT NULL
        CHECK (length(login_key) = 64),

    failures INTEGER NOT NULL
        CHECK (failures >= 1),

    window_started_at INTEGER NOT NULL,

    blocked_until INTEGER NOT NULL DEFAULT 0
        CHECK (blocked_until >= 0),

    updated_at INTEGER NOT NULL
) STRICT;

CREATE TABLE user_totp (
    user_id INTEGER PRIMARY KEY
        REFERENCES users(id)
        ON DELETE RESTRICT,

    secret_ciphertext TEXT NOT NULL
        CHECK (length(secret_ciphertext) > 0),

    last_used_step INTEGER NOT NULL
        CHECK (last_used_step >= 0),

    enabled_at INTEGER NOT NULL
) STRICT;

CREATE TABLE user_recovery_codes (
    user_id INTEGER NOT NULL
        REFERENCES user_totp(user_id)
        ON DELETE CASCADE,

    code_hash TEXT NOT NULL
        CHECK (length(code_hash) = 64)
        CHECK (code_hash NOT GLOB '*[^0-9a-f]*'),

    created_at INTEGER NOT NULL,

    used_at INTEGER
        CHECK (used_at IS NULL OR used_at >= created_at),

    PRIMARY KEY (user_id, code_hash)
) STRICT;

CREATE TABLE two_factor_limits (
    scope TEXT NOT NULL
        CHECK (scope IN ('ip', 'account')),

    subject TEXT NOT NULL
        CHECK (length(subject) BETWEEN 1 AND 64),

    failures INTEGER NOT NULL
        CHECK (failures >= 1),

    window_started_at INTEGER NOT NULL,

    blocked_until INTEGER NOT NULL DEFAULT 0
        CHECK (blocked_until >= 0),

    updated_at INTEGER NOT NULL,

    PRIMARY KEY (scope, subject)
) STRICT;

CREATE TABLE reauth_limits (
    user_id INTEGER PRIMARY KEY
        REFERENCES users(id) ON DELETE CASCADE,

    failures INTEGER NOT NULL
        CHECK (failures >= 1),

    window_started_at INTEGER NOT NULL,

    blocked_until INTEGER NOT NULL DEFAULT 0
        CHECK (blocked_until >= 0)
) STRICT;

CREATE TABLE profile_factor_limits (
    user_id INTEGER PRIMARY KEY
        REFERENCES users(id) ON DELETE CASCADE,

    failures INTEGER NOT NULL
        CHECK (failures >= 1),

    window_started_at INTEGER NOT NULL,

    blocked_until INTEGER NOT NULL DEFAULT 0
        CHECK (blocked_until >= 0)
) STRICT;

CREATE TABLE audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    actor_id INTEGER NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    action TEXT NOT NULL CHECK (length(action) BETWEEN 1 AND 64),
    target_type TEXT NOT NULL CHECK (length(target_type) BETWEEN 1 AND 64),
    target_id INTEGER NOT NULL CHECK (target_id > 0),
    safe_details TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    request_id TEXT NOT NULL CHECK (length(request_id) = 32)
) STRICT;

CREATE TABLE invitations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    token_hash TEXT NOT NULL UNIQUE CHECK(length(token_hash) = 64),
    created_by INTEGER NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL CHECK(expires_at > created_at),
    max_uses INTEGER NOT NULL CHECK(max_uses BETWEEN 1 AND 100),
    revoked_at INTEGER,
    revoked_by INTEGER REFERENCES users(id) ON DELETE RESTRICT,
    CHECK((revoked_at IS NULL) = (revoked_by IS NULL))
) STRICT;

CREATE TABLE invitation_uses (
    invitation_id INTEGER NOT NULL REFERENCES invitations(id) ON DELETE RESTRICT,
    user_id INTEGER NOT NULL UNIQUE REFERENCES users(id) ON DELETE RESTRICT,
    used_at INTEGER NOT NULL,
    request_id TEXT NOT NULL CHECK(length(request_id) = 32),
    PRIMARY KEY(invitation_id, user_id)
) STRICT;

CREATE TABLE registration_limits (
    ip TEXT PRIMARY KEY NOT NULL,
    failures INTEGER NOT NULL CHECK(failures > 0),
    window_started_at INTEGER NOT NULL,
    blocked_until INTEGER NOT NULL DEFAULT 0
) STRICT;

CREATE TABLE queues (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL CHECK (length(trim(name)) BETWEEN 1 AND 120),
    description TEXT NOT NULL DEFAULT '' CHECK (length(description) <= 2000),
    sort_order INTEGER NOT NULL DEFAULT 0 CHECK (sort_order BETWEEN 0 AND 999999),
    is_active INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0, 1)),
    revision INTEGER NOT NULL DEFAULT 1 CHECK (revision >= 1),
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
) STRICT;

CREATE TABLE queue_operators (
    queue_id INTEGER NOT NULL REFERENCES queues(id) ON DELETE RESTRICT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    PRIMARY KEY (queue_id, user_id)
) STRICT;

CREATE TABLE tickets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    author_id INTEGER NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    queue_id INTEGER NOT NULL REFERENCES queues(id) ON DELETE RESTRICT,
    operator_id INTEGER REFERENCES users(id) ON DELETE RESTRICT,
    subject TEXT NOT NULL CHECK(length(trim(subject)) BETWEEN 1 AND 200),
    status TEXT NOT NULL DEFAULT 'new' CHECK(status IN ('new','in_progress','waiting_user','closed')),
    source TEXT NOT NULL DEFAULT 'web' CHECK(source = 'web'),
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    first_response_at INTEGER,
    first_closed_at INTEGER,
    closed_at INTEGER,
    revision INTEGER NOT NULL DEFAULT 1 CHECK(revision >= 1),
    create_key TEXT NOT NULL CHECK(length(create_key) = 64),
    create_digest TEXT NOT NULL CHECK(length(create_digest) = 64),
    UNIQUE(author_id, create_key),
    CHECK((status = 'new' AND operator_id IS NULL) OR (status IN ('in_progress','waiting_user') AND operator_id IS NOT NULL) OR status = 'closed'),
    CHECK((status = 'closed' AND closed_at IS NOT NULL) OR (status <> 'closed' AND closed_at IS NULL))
) STRICT;

CREATE TABLE ticket_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ticket_id INTEGER NOT NULL REFERENCES tickets(id) ON DELETE RESTRICT,
    actor_id INTEGER NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    actor_name_snapshot TEXT NOT NULL,
    type TEXT NOT NULL CHECK(type IN ('created','claimed','assigned','returned','transferred','waiting','closed','reopened','operator_removed','response_received')),
    old_values TEXT NOT NULL,
    new_values TEXT NOT NULL,
    comment TEXT NOT NULL DEFAULT '' CHECK(length(comment) <= 10000),
    created_at INTEGER NOT NULL,
    request_id TEXT NOT NULL CHECK(length(request_id) = 32)
) STRICT;

CREATE TABLE ticket_reads (
    ticket_id INTEGER NOT NULL REFERENCES tickets(id) ON DELETE CASCADE,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    message_id INTEGER NOT NULL DEFAULT 0 CHECK(message_id>=0),
    event_id INTEGER NOT NULL DEFAULT 0 CHECK(event_id>=0),
    PRIMARY KEY(ticket_id,user_id)
) STRICT;

CREATE TABLE ticket_messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ticket_id INTEGER NOT NULL REFERENCES tickets(id) ON DELETE RESTRICT,
    author_id INTEGER NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    author_name_snapshot TEXT NOT NULL,
    author_role_snapshot TEXT NOT NULL CHECK(author_role_snapshot IN ('user','operator','admin')),
    body TEXT NOT NULL CHECK(length(trim(body)) <= 10000),
    created_at INTEGER NOT NULL
) STRICT;

CREATE TABLE ticket_reply_keys (
    ticket_id INTEGER NOT NULL REFERENCES tickets(id) ON DELETE CASCADE,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    operation_key TEXT NOT NULL CHECK(length(operation_key)=64),
    digest TEXT NOT NULL CHECK(length(digest)=64),
    message_id INTEGER NOT NULL REFERENCES ticket_messages(id) ON DELETE CASCADE,
    PRIMARY KEY(ticket_id,user_id,operation_key)
) STRICT;

CREATE TABLE ticket_attachments (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    message_id INTEGER NOT NULL REFERENCES ticket_messages(id) ON DELETE RESTRICT,
    storage_key TEXT NOT NULL UNIQUE CHECK(length(storage_key)=64 AND storage_key NOT GLOB '*[^0-9a-f]*'),
    original_name TEXT NOT NULL CHECK(length(original_name) BETWEEN 1 AND 255),
    mime_type TEXT NOT NULL CHECK(mime_type IN ('image/png','image/jpeg','application/pdf')),
    size_bytes INTEGER NOT NULL CHECK(size_bytes BETWEEN 1 AND 33554432),
    sha256 TEXT NOT NULL CHECK(length(sha256)=64 AND sha256 NOT GLOB '*[^0-9a-f]*'),
    created_at INTEGER NOT NULL
) STRICT;

CREATE TABLE file_deletion_jobs (
 storage_key TEXT PRIMARY KEY CHECK(length(storage_key)=64 AND storage_key NOT GLOB '*[^0-9a-f]*'),
 created_at INTEGER NOT NULL,
 attempts INTEGER NOT NULL DEFAULT 0 CHECK(attempts>=0),
 last_error TEXT NOT NULL DEFAULT ''
) STRICT;

CREATE INDEX idx_users_role_active
    ON users (role, is_active);

CREATE INDEX idx_login_ip_limits_updated
    ON login_ip_limits (updated_at);

CREATE INDEX idx_login_ip_limits_blocked
    ON login_ip_limits (blocked_until)
    WHERE blocked_until > 0;

CREATE INDEX idx_login_account_limits_updated
    ON login_account_limits (updated_at);

CREATE INDEX idx_two_factor_limits_updated
    ON two_factor_limits (updated_at);

CREATE INDEX idx_audit_log_created ON audit_log(created_at, id);

CREATE INDEX idx_audit_log_target ON audit_log(target_type, target_id, id);

CREATE INDEX idx_queues_order ON queues(is_active, sort_order, id);

CREATE INDEX idx_queue_operators_user ON queue_operators(user_id, queue_id);

CREATE INDEX idx_tickets_queue_status ON tickets(queue_id,status,operator_id);

CREATE INDEX idx_tickets_author ON tickets(author_id,updated_at,id);

CREATE INDEX idx_tickets_operator ON tickets(operator_id,status);

CREATE INDEX idx_tickets_updated ON tickets(updated_at,id);

CREATE INDEX idx_tickets_closed ON tickets(closed_at);

CREATE INDEX idx_ticket_events_ticket ON ticket_events(ticket_id,id);

CREATE INDEX idx_ticket_messages_ticket ON ticket_messages(ticket_id,id);

CREATE INDEX idx_ticket_messages_author_time ON ticket_messages(author_id,created_at);

CREATE INDEX idx_attachments_message ON ticket_attachments(message_id,id);

CREATE TRIGGER queue_operator_insert_guard BEFORE INSERT ON queue_operators
WHEN NOT EXISTS (SELECT 1 FROM users WHERE id = NEW.user_id AND role = 'operator' AND is_active = 1)
BEGIN
    SELECT RAISE(ABORT, 'Operator must be active');
END;

CREATE TRIGGER queue_operator_update_guard BEFORE UPDATE ON queue_operators
WHEN NOT EXISTS (SELECT 1 FROM users WHERE id = NEW.user_id AND role = 'operator' AND is_active = 1)
BEGIN
    SELECT RAISE(ABORT, 'Operator must be active');
END;

CREATE TRIGGER queue_operator_revoke AFTER UPDATE OF role, is_active ON users
WHEN OLD.role = 'operator' AND OLD.is_active = 1 AND (NEW.role <> 'operator' OR NEW.is_active <> 1)
BEGIN
    UPDATE queues SET revision = revision + 1, updated_at = NEW.updated_at
      WHERE id IN (SELECT queue_id FROM queue_operators WHERE user_id = NEW.id);
    DELETE FROM queue_operators WHERE user_id = NEW.id;
END;

CREATE TRIGGER tickets_insert_guard BEFORE INSERT ON tickets
WHEN NEW.status <> 'closed' AND (
    NOT EXISTS (SELECT 1 FROM queues WHERE id=NEW.queue_id AND is_active=1)
    OR (NEW.operator_id IS NOT NULL AND NOT EXISTS (
        SELECT 1 FROM users u WHERE u.id=NEW.operator_id AND u.is_active=1 AND
        (u.role='admin' OR (u.role='operator' AND u.id<>NEW.author_id AND EXISTS
        (SELECT 1 FROM queue_operators m WHERE m.queue_id=NEW.queue_id AND m.user_id=u.id)))
    ))
) BEGIN SELECT RAISE(ABORT,'Invalid open ticket assignment'); END;

CREATE TRIGGER tickets_update_guard BEFORE UPDATE ON tickets
WHEN NEW.status <> 'closed' AND (
    NOT EXISTS (SELECT 1 FROM queues WHERE id=NEW.queue_id AND is_active=1)
    OR (NEW.operator_id IS NOT NULL AND NOT EXISTS (
        SELECT 1 FROM users u WHERE u.id=NEW.operator_id AND u.is_active=1 AND
        (u.role='admin' OR (u.role='operator' AND u.id<>NEW.author_id AND EXISTS
        (SELECT 1 FROM queue_operators m WHERE m.queue_id=NEW.queue_id AND m.user_id=u.id)))
    ))
) BEGIN SELECT RAISE(ABORT,'Invalid open ticket assignment'); END;

CREATE TRIGGER tickets_queue_deactivate_guard BEFORE UPDATE OF is_active ON queues
WHEN NEW.is_active=0 AND EXISTS (SELECT 1 FROM tickets WHERE queue_id=OLD.id AND status<>'closed')
BEGIN SELECT RAISE(ABORT,'Queue has open tickets'); END;

CREATE TRIGGER tickets_membership_delete_guard BEFORE DELETE ON queue_operators
WHEN EXISTS (SELECT 1 FROM tickets WHERE queue_id=OLD.queue_id AND operator_id=OLD.user_id AND status<>'closed')
BEGIN SELECT RAISE(ABORT,'Release open tickets first'); END;

CREATE TRIGGER tickets_membership_update_guard BEFORE UPDATE ON queue_operators
WHEN (NEW.queue_id<>OLD.queue_id OR NEW.user_id<>OLD.user_id) AND EXISTS (SELECT 1 FROM tickets WHERE queue_id=OLD.queue_id AND operator_id=OLD.user_id AND status<>'closed')
BEGIN SELECT RAISE(ABORT,'Release open tickets first'); END;

CREATE TRIGGER tickets_user_role_guard BEFORE UPDATE OF role,is_active ON users
WHEN (NEW.role<>OLD.role OR NEW.is_active=0) AND EXISTS (SELECT 1 FROM tickets WHERE operator_id=OLD.id AND status<>'closed')
BEGIN SELECT RAISE(ABORT,'Release open tickets first'); END;

-- Preserve initial AUTOINCREMENT state of the legacy clean installation.
INSERT INTO sqlite_sequence(name,seq) VALUES ('ticket_events',0),('ticket_messages',0);
