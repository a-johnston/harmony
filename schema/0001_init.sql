-- M1 minimal schema extended by M4: multi-device identity via hash-chained
-- pairing chains and transfer keys. Roles/admin/audit (M5) and E2EE DM keys
-- (M6) extend this further; nothing here forecloses them.
--
-- Portable SQL, no engine-specific types (DESIGN.md -> Deployment). The two
-- per-channel sequence counters live on `channels` and are advanced in the same
-- transaction that writes the message, so position_seq / revision_seq stay
-- monotonic per channel.

-- Devices: each device's ML-DSA public key, the user it is authorized for, and
-- its committed transfer-key public half. `user_id` is the cached projection of
-- device authorization (the raw source of truth is `pairing_chain`);
-- `transfer_key` proves knowledge of the device secret for pairing/transfer
-- (DESIGN.md -> Device secret). M1 mapped a device to a user via
-- `users.root_device_key` alone; M4 adds paired devices.
CREATE TABLE IF NOT EXISTS devices (
    public_key    BLOB PRIMARY KEY,        -- 1312 bytes (ML-DSA-44)
    user_id       INTEGER REFERENCES users(id),
    transfer_key  BLOB,                    -- committed transfer-key public half
    registered_at INTEGER NOT NULL         -- unix millis
);

-- Users: per-server identity. `root_device_key` is the cached projection of the
-- folded chain's root (genesis plus any transfers); the chain remains the
-- source of truth, this is a cache for fast lookup and the admin query.
CREATE TABLE IF NOT EXISTS users (
    id               INTEGER PRIMARY KEY,
    root_device_key  BLOB NOT NULL REFERENCES devices(public_key),
    created_at       INTEGER NOT NULL
);

-- One user per identity root: two devices registering the same identity
-- concurrently resolve to one user (idempotent registration). Local databases
-- that predate this index must be recreated.
CREATE UNIQUE INDEX IF NOT EXISTS users_root_device_key_unique
    ON users (root_device_key);

-- pairing_chain: the raw, append-only event log of a user's device
-- authorization — the source of truth. One row per content-addressed event
-- (genesis, pairing merge-commit, un-pair, root-transfer), stored as its
-- canonical blob plus its hash. Uniqueness is per user: within one user's
-- history an event is stored once, but the same event can live under several
-- users — a device's genesis belongs both to the identity it roots and to
-- every identity it is paired into, and each history must be complete on its
-- own for the fold to replay it. The fold replays a user's
-- events in acceptance (`id`) order; the current root and authorized set are
-- cached in `users.root_device_key` / `devices.user_id`.
CREATE TABLE IF NOT EXISTS pairing_chain (
    id          INTEGER PRIMARY KEY,
    user_id     INTEGER NOT NULL REFERENCES users(id),
    event_hash  BLOB NOT NULL,             -- content-addressed identity
    event       BLOB NOT NULL,             -- canonical IdentityEvent blob
    version     INTEGER NOT NULL,          -- event format version
    accepted_at INTEGER NOT NULL,          -- unix millis
    UNIQUE (user_id, event_hash)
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

-- Roles (M5): server roles with a linear position and a permission set. A user's
-- effective permissions are the union across their roles, and the ADMIN
-- permission overrides every check (DESIGN.md -> Administration). Positions are
-- discord-style: a role may modify roles strictly below its own position. The
-- `permissions` mask is a `harmony-permissions` bit set stored as one INTEGER.
CREATE TABLE IF NOT EXISTS roles (
    id          INTEGER PRIMARY KEY,
    name        TEXT NOT NULL,
    position    INTEGER NOT NULL,           -- linear order; higher = more power
    permissions INTEGER NOT NULL,           -- harmony-permissions bit mask
    created_at  INTEGER NOT NULL
);

-- user_roles (M5): which roles a user holds. Permissions accumulate across the
-- roles a user is mapped to.
CREATE TABLE IF NOT EXISTS user_roles (
    user_id INTEGER NOT NULL REFERENCES users(id),
    role_id INTEGER NOT NULL REFERENCES roles(id),
    PRIMARY KEY (user_id, role_id)
);

-- settings (M5): simple key-value server settings. The waiting room is toggled
-- here (`waiting_room` = "1"/"0"); the admin controls it.
CREATE TABLE IF NOT EXISTS settings (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

-- pending_users (M5): the waiting room. A row here means the user is not
-- active: `status` 'pending' = awaiting admin approval, 'rejected' = the admin
-- turned them down (they stay blocked, and cannot redeem invites back in).
-- Approval deletes the row; rejection flips the status.
CREATE TABLE IF NOT EXISTS pending_users (
    user_id      INTEGER PRIMARY KEY REFERENCES users(id),
    requested_at INTEGER NOT NULL,
    status       TEXT NOT NULL DEFAULT 'pending'
);

-- invites (M5): invite codes a user can create and share to let others join.
-- NULL expires_at = never expires; NULL max_uses = unlimited uses.
CREATE TABLE IF NOT EXISTS invites (
    code       TEXT PRIMARY KEY,
    creator    INTEGER NOT NULL REFERENCES users(id),
    created_at INTEGER NOT NULL,
    expires_at INTEGER,
    max_uses   INTEGER,
    uses       INTEGER NOT NULL DEFAULT 0,
    revoked    INTEGER NOT NULL DEFAULT 0
);

-- events (M5): the server's append-only audit/moderation log — one global
-- monotonic sequence, retained in full. Every notable action appends a row:
-- chat mutations (who sent/deleted what), moderation actions, role changes,
-- channel CRUD, invites, and admin actions. This is the single complete
-- stream the moderation log reads, and it is deliberately not pruned
-- (DESIGN.md -> Data model).
CREATE TABLE IF NOT EXISTS events (
    id         INTEGER PRIMARY KEY,
    kind       TEXT NOT NULL,
    actor      INTEGER,
    target     INTEGER,
    detail     TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL
);

-- bans (M5): users banned from the server. A ban blocks reconnection at the
-- handshake until it is lifted (DESIGN.md -> Administration).
CREATE TABLE IF NOT EXISTS bans (
    user_id   INTEGER PRIMARY KEY REFERENCES users(id),
    banned_by INTEGER NOT NULL REFERENCES users(id),
    banned_at INTEGER NOT NULL,
    reason    TEXT NOT NULL DEFAULT ''
);

-- mutes (M5): server-wide mutes. A muted user's `Send` RPCs are refused
-- until the mute expires (NULL expires_at = indefinite).
CREATE TABLE IF NOT EXISTS mutes (
    user_id    INTEGER PRIMARY KEY REFERENCES users(id),
    muted_by   INTEGER NOT NULL REFERENCES users(id),
    muted_at   INTEGER NOT NULL,
    expires_at INTEGER
);

-- dm_keys (M6): the keyserver's store of each user's public DM key, served to
-- other users so they can encrypt DMs to them (DESIGN.md -> Trust model). The
-- matching private key material lives on the user's devices (shared via
-- pairing), never on the server. `auth_signature` is the owner's ML-DSA
-- signature over `public_key`; the server stores and serves it but does not
-- verify it (a trusted keyserver — recipients verify it themselves).
CREATE TABLE IF NOT EXISTS dm_keys (
    user_id        INTEGER PRIMARY KEY REFERENCES users(id),
    public_key     BLOB NOT NULL,
    auth_signature BLOB NOT NULL,
    updated_at     INTEGER NOT NULL
);

-- dm_channels (M6): which two users a `dm`-kind channel connects. The pair is
-- stored canonically (user_a < user_b) under a UNIQUE constraint, so
-- (Alice,Bob) and (Bob,Alice) resolve to one channel and find-or-create can
-- never duplicate it. A dm channel is served only to these two users.
CREATE TABLE IF NOT EXISTS dm_channels (
    channel_id  INTEGER PRIMARY KEY REFERENCES channels(id),
    user_a      INTEGER NOT NULL REFERENCES users(id),
    user_b      INTEGER NOT NULL REFERENCES users(id),
    UNIQUE (user_a, user_b)
);