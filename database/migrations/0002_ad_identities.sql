-- Domain identities are separate from local logins. Existing users are not linked.
CREATE TABLE ad_identities (
    user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE RESTRICT,
    domain_guid TEXT NOT NULL CHECK (length(domain_guid)=36 AND domain_guid NOT GLOB '*[^0-9a-f-]*'),
    object_guid TEXT NOT NULL CHECK (length(object_guid)=36 AND object_guid NOT GLOB '*[^0-9a-f-]*'),
    directory_login TEXT NOT NULL CHECK (length(directory_login) BETWEEN 1 AND 384),
    credential_epoch TEXT NOT NULL CHECK (length(credential_epoch) BETWEEN 1 AND 19 AND credential_epoch NOT GLOB '*[^0-9]*'),
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    UNIQUE (domain_guid,object_guid)
) STRICT;
CREATE TRIGGER ad_identity_insert_guard BEFORE INSERT ON ad_identities
WHEN NOT EXISTS (SELECT 1 FROM users WHERE id=NEW.user_id AND password_hash='!ad-managed' AND must_change_password=0 AND role='user')
BEGIN SELECT RAISE(ABORT,'AD identity requires a new AD-managed user'); END;
CREATE TRIGGER ad_identity_immutable BEFORE UPDATE OF user_id,domain_guid,object_guid ON ad_identities
BEGIN SELECT RAISE(ABORT,'AD identity binding is immutable'); END;
CREATE TRIGGER ad_identity_no_delete BEFORE DELETE ON ad_identities
BEGIN SELECT RAISE(ABORT,'AD identity binding is retained'); END;
CREATE TRIGGER ad_local_password_guard BEFORE UPDATE OF password_hash,must_change_password ON users
WHEN EXISTS (SELECT 1 FROM ad_identities WHERE user_id=OLD.id)
 AND (NEW.password_hash<>'!ad-managed' OR NEW.must_change_password<>0)
BEGIN SELECT RAISE(ABORT,'AD-managed account has no local password'); END;
