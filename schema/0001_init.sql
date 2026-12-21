-- M1 minimal schema: single-device identity, text channels, the message log,
-- and last-read. Pairing chains (M4), roles/admin/audit (M5), and E2EE DM keys
-- (M6) extend this; nothing here forecloses them.
--
-- Portable SQL, no engine-specific types (DESIGN.md -> Deployment). The two
-- per-channel sequence counters live on `channels` and are advanced in the same
-- transaction that writes the message, so position_seq / revision_seq stay
-- monotonic per channel.

-- Devices: each device's ML-DSA public key. In M1 a device maps to one user;
-- the pairing chain arrives in M4.
CREATE TABLE IF NOT EXISTS devices (
    public_key    BLOB PRIMARY KEY,        -- 1312 bytes (ML-DSA-44)
    registered_at INTEGER NOT NULL         -- unix millis
);

-- Users: per-server identity. The root device is the one that registered.
CREATE TABLE IF NOT EXISTS users (
    id               INTEGER PRIMARY KEY,
    root_device_key  BLOB NOT NULL REFERENCES devices(public_key),
    created_at       INTEGER NOT NULL
);

-- Channels: text channels in M1 (voice/dm kinds arrive later). next_position_seq
-- and next_revision_seq are the per-channel monotonic sources for the two seqs.
CREATE TABLE IF NOT EXISTS channels (
    id                INTEGER PRIMARY KEY,
    kind              TEXT NOT NULL,       -- 'text'
    name              TEXT,
    next_position_seq INTEGER NOT NULL DEFAULT 1,
    next_revision_seq INTEGER NOT NULL DEFAULT 1,
    created_at        INTEGER NOT NULL
);

-- Messages: current state, one row per message (no version rows). Edits update
-- in place and bump revision_seq; deletes set deleted_at (tombstone) so gap-fill
-- can replay them. content is plaintext for channels, ciphertext for DMs (M6).
CREATE TABLE IF NOT EXISTS messages (
    id           INTEGER PRIMARY KEY,
    channel_id   INTEGER NOT NULL REFERENCES channels(id),
    author       INTEGER NOT NULL REFERENCES users(id),
    position_seq INTEGER NOT NULL,         -- set at creation, never changes
    revision_seq INTEGER NOT NULL,         -- bumped on create/edit/delete
    content      TEXT,
    created_at   INTEGER NOT NULL,
    edited_at    INTEGER,
    deleted_at   INTEGER,
    UNIQUE (channel_id, position_seq)
);

-- History read path: current messages in a channel, ordered by position.
CREATE INDEX IF NOT EXISTS idx_messages_channel_position ON messages (channel_id, position_seq);

-- Gap-fill read path: messages changed since a revision cursor.
CREATE INDEX IF NOT EXISTS idx_messages_channel_revision ON messages (channel_id, revision_seq);

-- Last-read: per user per channel, the last position_seq read. Server-owned so
-- every device agrees (DESIGN.md -> Protocol / Sync).
CREATE TABLE IF NOT EXISTS last_read (
    user_id      INTEGER NOT NULL REFERENCES users(id),
    channel_id   INTEGER NOT NULL REFERENCES channels(id),
    position_seq INTEGER NOT NULL,
    PRIMARY KEY (user_id, channel_id)
);