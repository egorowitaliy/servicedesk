-- Persistent, per-GUID directory eligibility latch. Existing mappings default to unknown/not denied.
ALTER TABLE ad_identities ADD COLUMN directory_denied INTEGER NOT NULL DEFAULT 0 CHECK (directory_denied>=0);
