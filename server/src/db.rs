//! SQLite data layer. All query logic lives here, behind this module, so the
//! rest of the server talks to a small set of domain methods rather than SQL.
//!
//! The schema is brought up to date on connect by a small migration runner
//! ([`run_migrations`]); each migration runs once, tracked in a version table.
//! Sequence numbers and ids are `u64` on the wire but SQLite `INTEGER` (i64)
//! at rest; the casts are isolated to this module.

use std::str::FromStr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, bail, Context, Result};
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePool, SqliteRow};
use sqlx::Row;

use harmony_permissions::{perms, Permissions};
use harmony_protocol::{
    AuditEvent, BanInfo, Change, ChannelId, ChannelInfo, ChannelKind, ChannelSummary, InviteInfo,
    Message, MessageId, PendingUser, PositionSeq, RevisionSeq, RoleId, RoleInfo, UserHandle,
    UserId,
};

/// SQLite serialises writes no matter how many connections open, but in WAL
/// mode readers run alongside the writer. A pool of a single connection would
/// serialise everything, so handshakes and message handling would queue behind
/// one another; a modest pool lets reads proceed in parallel.
const MAX_DB_CONNECTIONS: u32 = 8;

/// How long a connection waits for the write lock before failing. SQLite
/// serialises writes regardless; this only decides how politely a writer waits
/// its turn instead of returning SQLITE_BUSY immediately.
const DB_BUSY_TIMEOUT: Duration = Duration::from_secs(10);

/// One schema migration: a version (its leading file number), a name, and the
/// SQL to run. Migrations apply once each, in version order.
pub struct Migration {
    pub version: i64,
    pub name: &'static str,
    pub sql: &'static str,
}

/// The ordered schema migrations, applied on connect to any database that has
/// not yet recorded them. The SQL lives in readable `.sql` files under
/// `schema/`; a new change is a new numbered file plus an entry here.
pub const MIGRATIONS: &[Migration] = &[
    Migration {
        version: 1,
        name: "0001_init",
        sql: include_str!("../../schema/0001_init.sql"),
    },
    Migration {
        version: 2,
        name: "0002_user_handles",
        sql: include_str!("../../schema/0002_user_handles.sql"),
    },
];

fn now_millis() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// Bring the schema up to date. Creates the version table, then applies every
/// migration the database has not recorded, each in its own transaction so a
/// failure leaves the schema as it was.
///
/// A database with no recorded version is either brand-new — every migration
/// runs — or *legacy*: it predates this system but already carries the schema
/// (the old code re-applied idempotent files on every connect). A legacy
/// database is baselined at the latest version without re-running; one that is
/// genuinely behind the schema should be recreated rather than baselined.
async fn run_migrations(pool: &SqlitePool) -> Result<()> {
    sqlx::raw_sql(
        "CREATE TABLE IF NOT EXISTS schema_migrations (
            version    INTEGER PRIMARY KEY,
            name       TEXT    NOT NULL,
            applied_at INTEGER NOT NULL
         )",
    )
    .execute(pool)
    .await
    .context("create schema_migrations table")?;

    let current: i64 =
        sqlx::query_scalar("SELECT COALESCE(MAX(version), 0) FROM schema_migrations")
            .fetch_one(pool)
            .await
            .context("read schema version")?;

    // No recorded version: brand-new (run everything) or legacy (baseline).
    if current == 0 && table_exists(pool, "users").await? {
        for m in MIGRATIONS {
            sqlx::query(
                "INSERT INTO schema_migrations (version, name, applied_at) VALUES (?, ?, ?)",
            )
            .bind(m.version)
            .bind(m.name)
            .bind(now_millis())
            .execute(pool)
            .await
            .context("record baseline migration")?;
        }
        return Ok(());
    }

    for m in MIGRATIONS {
        if m.version <= current {
            continue;
        }
        let mut tx = pool.begin().await.context("begin migration")?;
        sqlx::raw_sql(m.sql)
            .execute(&mut *tx)
            .await
            .with_context(|| format!("apply migration {}", m.name))?;
        sqlx::query("INSERT INTO schema_migrations (version, name, applied_at) VALUES (?, ?, ?)")
            .bind(m.version)
            .bind(m.name)
            .bind(now_millis())
            .execute(&mut *tx)
            .await
            .context("record migration")?;
        tx.commit().await.context("commit migration")?;
    }
    Ok(())
}

/// Whether a table exists — tells a brand-new database from a legacy one.
async fn table_exists(pool: &SqlitePool, name: &str) -> Result<bool> {
    let count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?")
            .bind(name)
            .fetch_one(pool)
            .await
            .context("check for existing schema")?;
    Ok(count > 0)
}

/// A user's waiting-room state (M5). See [`Db::account_status`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccountStatus {
    /// Free to use the server.
    Active,
    /// Awaiting admin approval (the waiting room is on).
    Pending,
    /// Turned down by the admin: stays blocked and cannot redeem invites back
    /// in.
    Rejected,
}

#[derive(Clone)]
pub struct Db {
    pool: SqlitePool,
}

impl Db {
    /// Connect (creating the file if needed) and apply the schema.
    pub async fn connect(db_url: &str) -> Result<Self> {
        let options = SqliteConnectOptions::from_str(db_url)
            .with_context(|| format!("invalid SQLite URL: {db_url}"))?
            .create_if_missing(true);
        Self::from_options(options).await
    }

    /// Connect with explicit options and bring the schema up to date. WAL mode
    /// and a busy timeout are applied to every connection here, so callers do
    /// not need to set them.
    pub async fn from_options(options: SqliteConnectOptions) -> Result<Self> {
        let options = options
            .journal_mode(SqliteJournalMode::Wal)
            .busy_timeout(DB_BUSY_TIMEOUT);
        let pool = sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(MAX_DB_CONNECTIONS)
            .connect_with(options)
            .await
            .context("connect SQLite")?;
        run_migrations(&pool).await?;
        Self::seed_default_roles(&pool).await?;
        Ok(Self { pool })
    }

    /// Seed the default roles (idempotent, matched by name): the baseline
    /// `member` role, the `moderator` role, and the `admin` role. Runs on
    /// connect so they exist before the first user is created — the key-server
    /// bootstraps the very first user as admin, everyone else as a member.
    async fn seed_default_roles(pool: &SqlitePool) -> Result<()> {
        let member = Permissions::from_bits(
            perms::VIEW_CHANNEL | perms::SEND_MESSAGES | perms::CONNECT | perms::SPEAK,
        );
        let moderator = Permissions::from_bits(
            perms::MODERATE
                | perms::VIEW_CHANNEL
                | perms::SEND_MESSAGES
                | perms::CONNECT
                | perms::SPEAK,
        );
        for (name, position, permissions) in [
            ("member", 0i64, member),
            ("moderator", 50i64, moderator),
            ("admin", 100i64, Permissions::DEFINED),
        ] {
            let count: i64 = sqlx::query("SELECT COUNT(*) AS n FROM roles WHERE name = ?")
                .bind(name)
                .fetch_one(pool)
                .await?
                .get("n");
            if count == 0 {
                sqlx::query(
                    "INSERT INTO roles (name, position, permissions, created_at) \
                     VALUES (?, ?, ?, ?)",
                )
                .bind(name)
                .bind(position)
                .bind(permissions.bits() as i64)
                .bind(now_millis())
                .execute(pool)
                .await?;
            }
        }
        Ok(())
    }

    /// Escape hatch for tests / seeding; prefer the domain methods.
    pub fn pool(&self) -> &SqlitePool {
        &self.pool
    }

    /// A user's effective permissions: the union across the roles they hold
    /// (DESIGN.md -> Administration). The caller folds this with
    /// [`harmony_permissions::allows`] to gate an action.
    pub async fn permissions_for(&self, user_id: UserId) -> Result<Permissions> {
        let rows = sqlx::query(
            "SELECT r.permissions FROM roles r JOIN user_roles ur ON ur.role_id = r.id WHERE ur.user_id = ?",
        )
        .bind(user_id as i64)
        .fetch_all(&self.pool)
        .await?;
        let mut effective = Permissions::EMPTY;
        for row in rows {
            let bits: i64 = row.get("permissions");
            effective = effective.union(Permissions::from_bits(bits as u64));
        }
        Ok(effective)
    }

    /// Whether `user_id` is subject to the waiting room (M5). Only [`AccountStatus::Active`]
    /// users may use the server; the one exception is invite redemption, which
    /// lifts a pending user. The status is read fresh per check (not cached at
    /// connect) so an approval that lands mid-connection takes effect at once.
    pub async fn account_status(&self, user_id: UserId) -> Result<AccountStatus> {
        let row = sqlx::query("SELECT status FROM pending_users WHERE user_id = ?")
            .bind(user_id as i64)
            .fetch_optional(&self.pool)
            .await?;
        Ok(match row.map(|r| r.get::<String, _>("status")).as_deref() {
            Some("pending") => AccountStatus::Pending,
            Some("rejected") => AccountStatus::Rejected,
            _ => AccountStatus::Active,
        })
    }

    /// Users awaiting approval, oldest first (M5 waiting room).
    pub async fn list_pending_users(&self) -> Result<Vec<PendingUser>> {
        let rows = sqlx::query(
            "SELECT user_id, requested_at FROM pending_users WHERE status = 'pending' ORDER BY requested_at ASC",
        )
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .iter()
            .map(|row| PendingUser {
                user_id: row.get::<i64, _>("user_id") as u64,
                requested_at: row.get("requested_at"),
            })
            .collect())
    }

    /// Approve a pending — or previously rejected — user: removes their
    /// waiting-room record, restoring full access. Returns false if the user
    /// was never in the waiting room.
    pub async fn approve_user(&self, user_id: UserId) -> Result<bool> {
        let existed: i64 = sqlx::query("SELECT COUNT(*) AS n FROM pending_users WHERE user_id = ?")
            .bind(user_id as i64)
            .fetch_one(&self.pool)
            .await?
            .get("n");
        if existed == 0 {
            return Ok(false);
        }
        sqlx::query("DELETE FROM pending_users WHERE user_id = ?")
            .bind(user_id as i64)
            .execute(&self.pool)
            .await?;
        Ok(true)
    }

    /// Reject a user awaiting approval: their record flips to `rejected`, so
    /// they stay blocked (and cannot redeem invites back in). Returns false if
    /// they were not pending.
    pub async fn reject_user(&self, user_id: UserId) -> Result<bool> {
        let updated = sqlx::query(
            "UPDATE pending_users SET status = 'rejected' WHERE user_id = ? AND status = 'pending'",
        )
        .bind(user_id as i64)
        .execute(&self.pool)
        .await?
        .rows_affected();
        Ok(updated > 0)
    }

    /// Toggle the waiting room (M5): while on, brand-new users await approval
    /// instead of joining directly.
    pub async fn set_waiting_room(&self, enabled: bool) -> Result<()> {
        sqlx::query(
            "INSERT INTO settings (key, value) VALUES ('waiting_room', ?) \
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        )
        .bind(if enabled { "1" } else { "0" })
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// All roles, ordered by position (M5 administration).
    pub async fn list_roles(&self) -> Result<Vec<RoleInfo>> {
        let rows = sqlx::query(
            "SELECT id, name, position, permissions FROM roles ORDER BY position ASC, id ASC",
        )
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .iter()
            .map(|row| RoleInfo {
                id: row.get::<i64, _>("id") as u64,
                name: row.get("name"),
                position: row.get("position"),
                permissions: row.get::<i64, _>("permissions") as u64,
            })
            .collect())
    }

    /// The highest role position `user_id` holds — the ceiling of the
    /// edit-below-highest rule. A user with no roles gets -1 (they can edit
    /// nothing).
    pub async fn highest_position(&self, user_id: UserId) -> Result<i64> {
        let highest: Option<i64> = sqlx::query(
            "SELECT MAX(r.position) AS p FROM roles r JOIN user_roles ur ON ur.role_id = r.id WHERE ur.user_id = ?",
        )
        .bind(user_id as i64)
        .fetch_one(&self.pool)
        .await?
        .get("p");
        Ok(highest.unwrap_or(-1))
    }

    /// A role's position, or `None` if there is no such role.
    pub async fn role_position(&self, role_id: RoleId) -> Result<Option<i64>> {
        let row = sqlx::query("SELECT position FROM roles WHERE id = ?")
            .bind(role_id as i64)
            .fetch_optional(&self.pool)
            .await?;
        Ok(row.map(|r| r.get::<i64, _>("position")))
    }

    /// Whether a user exists.
    pub async fn user_exists(&self, user_id: UserId) -> Result<bool> {
        let n: i64 = sqlx::query("SELECT COUNT(*) AS n FROM users WHERE id = ?")
            .bind(user_id as i64)
            .fetch_one(&self.pool)
            .await?
            .get("n");
        Ok(n > 0)
    }

    /// Set a user's display handle (phase 4). Validation is the caller's job;
    /// this is the data operation.
    pub async fn set_handle(&self, user_id: UserId, handle: &str) -> Result<()> {
        sqlx::query("UPDATE users SET handle = ? WHERE id = ?")
            .bind(handle)
            .bind(user_id as i64)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Every user's display handle, for the on-connect
    /// [`Frame::HandlesReceived`] push. Users without a handle are omitted.
    pub async fn all_handles(&self) -> Result<Vec<UserHandle>> {
        let rows = sqlx::query("SELECT id, handle FROM users WHERE handle IS NOT NULL ORDER BY id")
            .fetch_all(&self.pool)
            .await?;
        Ok(rows
            .iter()
            .map(|r| UserHandle {
                user_id: r.get::<i64, _>("id") as UserId,
                handle: r.get("handle"),
            })
            .collect())
    }

    /// Grant `role_id` to `user_id` (idempotent). Authorization is the
    /// caller's job (MANAGE_ROLES + edit-below-highest); this is the data
    /// operation.
    pub async fn grant_role(&self, user_id: UserId, role_id: RoleId) -> Result<()> {
        sqlx::query(
            "INSERT INTO user_roles (user_id, role_id) VALUES (?, ?) ON CONFLICT(user_id, role_id) DO NOTHING",
        )
        .bind(user_id as i64)
        .bind(role_id as i64)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Revoke `role_id` from `user_id` (idempotent).
    pub async fn revoke_role(&self, user_id: UserId, role_id: RoleId) -> Result<()> {
        sqlx::query("DELETE FROM user_roles WHERE user_id = ? AND role_id = ?")
            .bind(user_id as i64)
            .bind(role_id as i64)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Create an invite code (M5). `ttl_ms` is milliseconds from creation;
    /// `None` means no expiry, `max_uses` `None` means unlimited.
    pub async fn create_invite(
        &self,
        creator: UserId,
        code: &str,
        max_uses: Option<u32>,
        ttl_ms: Option<i64>,
    ) -> Result<InviteInfo> {
        let now = now_millis();
        let expires_at = ttl_ms.map(|ttl| now + ttl);
        sqlx::query(
            "INSERT INTO invites (code, creator, created_at, expires_at, max_uses) VALUES (?, ?, ?, ?, ?)",
        )
        .bind(code)
        .bind(creator as i64)
        .bind(now)
        .bind(expires_at)
        .bind(max_uses.map(|m| m as i64))
        .execute(&self.pool)
        .await?;
        Ok(InviteInfo {
            code: code.to_string(),
            creator,
            created_at: now,
            expires_at,
            max_uses,
            uses: 0,
        })
    }

    /// The active (non-revoked) invite codes, oldest first.
    pub async fn list_invites(&self) -> Result<Vec<InviteInfo>> {
        let rows = sqlx::query(
            "SELECT code, creator, created_at, expires_at, max_uses, uses FROM invites WHERE revoked = 0 ORDER BY created_at ASC",
        )
        .fetch_all(&self.pool)
        .await?;
        Ok(rows.iter().map(row_to_invite).collect())
    }

    /// The creator of an invite code, or `None` if there is no such code.
    pub async fn invite_creator(&self, code: &str) -> Result<Option<UserId>> {
        let row = sqlx::query("SELECT creator FROM invites WHERE code = ?")
            .bind(code)
            .fetch_optional(&self.pool)
            .await?;
        Ok(row.map(|r| r.get::<i64, _>("creator") as u64))
    }

    /// Revoke an invite code. Returns false if there is no such code.
    pub async fn revoke_invite(&self, code: &str) -> Result<bool> {
        let updated = sqlx::query("UPDATE invites SET revoked = 1 WHERE code = ?")
            .bind(code)
            .execute(&self.pool)
            .await?
            .rows_affected();
        Ok(updated > 0)
    }

    /// Redeem an invite code (M5): validates it and bumps its use count. An
    /// invalid code (missing, revoked, expired, or fully used) is an error
    /// carrying the reason; lifting the redeemer out of the waiting room is
    /// the caller's job, since it depends on their status.
    pub async fn redeem_invite(&self, code: &str) -> Result<()> {
        let row =
            sqlx::query("SELECT revoked, expires_at, max_uses, uses FROM invites WHERE code = ?")
                .bind(code)
                .fetch_optional(&self.pool)
                .await?
                .ok_or_else(|| anyhow!("no such invite code"))?;
        let revoked: i64 = row.get("revoked");
        let expires_at: Option<i64> = row.get("expires_at");
        let max_uses: Option<i64> = row.get("max_uses");
        let uses: i64 = row.get("uses");
        if revoked != 0 {
            bail!("invite has been revoked");
        }
        if expires_at.is_some_and(|e| e <= now_millis()) {
            bail!("invite has expired");
        }
        if let Some(max) = max_uses {
            if uses >= max {
                bail!("invite has reached its usage limit");
            }
        }
        sqlx::query("UPDATE invites SET uses = uses + 1 WHERE code = ?")
            .bind(code)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// A message by id, if it exists and is not deleted.
    pub async fn get_message(&self, message_id: MessageId) -> Result<Option<Message>> {
        let row = sqlx::query(
            "SELECT id, channel_id, author, position_seq, revision_seq, content, created_at, edited_at \
             FROM messages WHERE id = ? AND deleted_at IS NULL",
        )
        .bind(message_id as i64)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.as_ref().map(row_to_message))
    }

    /// Tombstone a message (M5 deletion): stamp `deleted_at`, assign the
    /// channel's next revision to the row so gap-fill replays the deletion,
    /// and bump the channel counter — all in one transaction. Returns the
    /// message as it was, with the revision the deletion was assigned.
    pub async fn delete_message(&self, message_id: MessageId) -> Result<Message> {
        let now = now_millis();
        let mut tx = self.pool.begin().await?;
        let row = sqlx::query(
            "SELECT id, channel_id, author, position_seq, revision_seq, content, created_at, edited_at \
             FROM messages WHERE id = ? AND deleted_at IS NULL",
        )
        .bind(message_id as i64)
        .fetch_optional(&mut *tx)
        .await?
        .context("message not found")?;
        let mut message = row_to_message(&row);
        let next: i64 = sqlx::query("SELECT next_revision_seq FROM channels WHERE id = ?")
            .bind(message.channel_id as i64)
            .fetch_one(&mut *tx)
            .await?
            .get("next_revision_seq");
        sqlx::query("UPDATE messages SET deleted_at = ?, revision_seq = ? WHERE id = ?")
            .bind(now)
            .bind(next)
            .bind(message_id as i64)
            .execute(&mut *tx)
            .await?;
        sqlx::query("UPDATE channels SET next_revision_seq = ? WHERE id = ?")
            .bind(next + 1)
            .bind(message.channel_id as i64)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        message.revision_seq = next as u64;
        Ok(message)
    }

    /// Whether `user_id` is banned (M5).
    pub async fn is_banned(&self, user_id: UserId) -> Result<bool> {
        let n: i64 = sqlx::query("SELECT COUNT(*) AS n FROM bans WHERE user_id = ?")
            .bind(user_id as i64)
            .fetch_one(&self.pool)
            .await?
            .get("n");
        Ok(n > 0)
    }

    /// Ban `user_id` (a re-ban updates the reason).
    pub async fn ban_user(&self, user_id: UserId, banned_by: UserId, reason: &str) -> Result<()> {
        sqlx::query(
            "INSERT INTO bans (user_id, banned_by, banned_at, reason) VALUES (?, ?, ?, ?) \
             ON CONFLICT(user_id) DO UPDATE SET \
               banned_by = excluded.banned_by, \
               banned_at = excluded.banned_at, \
               reason = excluded.reason",
        )
        .bind(user_id as i64)
        .bind(banned_by as i64)
        .bind(now_millis())
        .bind(reason)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Lift a ban. Returns false if the user was not banned.
    pub async fn unban_user(&self, user_id: UserId) -> Result<bool> {
        let updated = sqlx::query("DELETE FROM bans WHERE user_id = ?")
            .bind(user_id as i64)
            .execute(&self.pool)
            .await?
            .rows_affected();
        Ok(updated > 0)
    }

    /// The active bans, newest first.
    pub async fn list_bans(&self) -> Result<Vec<BanInfo>> {
        let rows = sqlx::query(
            "SELECT user_id, banned_by, banned_at, reason FROM bans ORDER BY banned_at DESC, user_id ASC",
        )
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .iter()
            .map(|row| BanInfo {
                user_id: row.get::<i64, _>("user_id") as u64,
                banned_by: row.get::<i64, _>("banned_by") as u64,
                banned_at: row.get("banned_at"),
                reason: row.get("reason"),
            })
            .collect())
    }

    /// Whether `user_id` is muted right now: a missing row means no mute; a
    /// row with no expiry mutes indefinitely; an expired mute does not count
    /// (the stale row is harmless and is overwritten by the next mute).
    pub async fn is_muted(&self, user_id: UserId) -> Result<bool> {
        let row = sqlx::query("SELECT expires_at FROM mutes WHERE user_id = ?")
            .bind(user_id as i64)
            .fetch_optional(&self.pool)
            .await?;
        Ok(match row {
            None => false,
            Some(r) => r
                .get::<Option<i64>, _>("expires_at")
                .is_none_or(|e| e > now_millis()),
        })
    }

    /// Mute `user_id` server-wide (a re-mute restarts the window).
    /// `duration_ms` of `None` mutes indefinitely.
    pub async fn mute_user(
        &self,
        user_id: UserId,
        muted_by: UserId,
        duration_ms: Option<i64>,
    ) -> Result<()> {
        let now = now_millis();
        let expires_at = duration_ms.map(|d| now + d);
        sqlx::query(
            "INSERT INTO mutes (user_id, muted_by, muted_at, expires_at) VALUES (?, ?, ?, ?) \
             ON CONFLICT(user_id) DO UPDATE SET \
               muted_by = excluded.muted_by, \
               muted_at = excluded.muted_at, \
               expires_at = excluded.expires_at",
        )
        .bind(user_id as i64)
        .bind(muted_by as i64)
        .bind(now)
        .bind(expires_at)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Lift a mute. Returns false if the user was not muted.
    pub async fn unmute_user(&self, user_id: UserId) -> Result<bool> {
        let updated = sqlx::query("DELETE FROM mutes WHERE user_id = ?")
            .bind(user_id as i64)
            .execute(&self.pool)
            .await?
            .rows_affected();
        Ok(updated > 0)
    }

    /// Store (or replace) a user's public DM key and its authentication
    /// signature — the keyserver's store for M6 E2EE DMs. Upsert: publishing
    /// again rotates the key. The server does not verify the signature (it is a
    /// trusted keyserver; recipients verify it themselves).
    pub async fn store_dm_key(
        &self,
        user_id: UserId,
        public_key: &[u8],
        signature: &[u8],
    ) -> Result<()> {
        sqlx::query(
            "INSERT INTO dm_keys (user_id, public_key, auth_signature, updated_at) \
             VALUES (?, ?, ?, ?) \
             ON CONFLICT(user_id) DO UPDATE SET \
               public_key = excluded.public_key, \
               auth_signature = excluded.auth_signature, \
               updated_at = excluded.updated_at",
        )
        .bind(user_id as i64)
        .bind(public_key)
        .bind(signature)
        .bind(now_millis())
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// A user's published DM key and its authentication signature, if any.
    pub async fn get_dm_key(&self, user_id: UserId) -> Result<Option<(Vec<u8>, Vec<u8>)>> {
        let row = sqlx::query("SELECT public_key, auth_signature FROM dm_keys WHERE user_id = ?")
            .bind(user_id as i64)
            .fetch_optional(&self.pool)
            .await?;
        Ok(row.map(|r| {
            (
                r.get::<Vec<u8>, _>("public_key"),
                r.get::<Vec<u8>, _>("auth_signature"),
            )
        }))
    }

    /// Append one row to the audit log (M5). Best-effort by contract: callers
    /// treat a failed write as non-fatal, because the action being recorded
    /// already happened.
    pub async fn record_event(
        &self,
        kind: &str,
        actor: Option<UserId>,
        target: Option<u64>,
        detail: &str,
    ) -> Result<()> {
        sqlx::query(
            "INSERT INTO events (kind, actor, target, detail, created_at) VALUES (?, ?, ?, ?, ?)",
        )
        .bind(kind)
        .bind(actor.map(|a| a as i64))
        .bind(target.map(|t| t as i64))
        .bind(detail)
        .bind(now_millis())
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// A page of the audit log. A `before_id` of 0 means "the latest page";
    /// otherwise only rows strictly before that id. Returned ordered by id
    /// ascending, mirroring [`Db::get_history`].
    pub async fn list_events(&self, before_id: u64, limit: u32) -> Result<Vec<AuditEvent>> {
        let bound = if before_id == 0 {
            i64::MAX
        } else {
            before_id as i64
        };
        let rows = sqlx::query(
            "SELECT id, kind, actor, target, detail, created_at FROM events WHERE id < ? ORDER BY id DESC LIMIT ?",
        )
        .bind(bound)
        .bind(limit as i64)
        .fetch_all(&self.pool)
        .await?;
        let mut events: Vec<AuditEvent> = rows
            .iter()
            .map(|row| AuditEvent {
                id: row.get::<i64, _>("id") as u64,
                kind: row.get("kind"),
                actor: row.get::<Option<i64>, _>("actor").map(|a| a as u64),
                target: row.get::<Option<i64>, _>("target").map(|t| t as u64),
                detail: row.get("detail"),
                created_at: row.get("created_at"),
            })
            .collect();
        events.reverse();
        Ok(events)
    }

    /// Create a channel — the data-layer operation; authorization gating lives
    /// at the protocol layer. Returns the new channel id.
    pub async fn create_channel(&self, kind: &str, name: &str) -> Result<ChannelId> {
        let now = now_millis();
        let id = sqlx::query("INSERT INTO channels (kind, name, created_at) VALUES (?, ?, ?)")
            .bind(kind)
            .bind(name)
            .bind(now)
            .execute(&self.pool)
            .await?
            .last_insert_rowid();
        Ok(id as u64)
    }

    /// Find or create the `dm` channel between two users. The pair is stored
    /// canonically (user_a < user_b) so both directions resolve to one channel.
    /// Runs in a transaction; the single-connection pool serializes concurrent
    /// opens, and the UNIQUE(user_a, user_b) constraint is the backstop.
    pub async fn open_dm_channel(&self, a: UserId, b: UserId) -> Result<ChannelId> {
        let (user_a, user_b) = if a <= b { (a, b) } else { (b, a) };
        let mut tx = self.pool.begin().await?;
        if let Some(row) =
            sqlx::query("SELECT channel_id FROM dm_channels WHERE user_a = ? AND user_b = ?")
                .bind(user_a as i64)
                .bind(user_b as i64)
                .fetch_optional(&mut *tx)
                .await?
        {
            let id = row.get::<i64, _>("channel_id") as u64;
            tx.commit().await?;
            return Ok(id);
        }
        let channel_id =
            sqlx::query("INSERT INTO channels (kind, name, created_at) VALUES ('dm', NULL, ?)")
                .bind(now_millis())
                .execute(&mut *tx)
                .await?
                .last_insert_rowid() as u64;
        sqlx::query("INSERT INTO dm_channels (channel_id, user_a, user_b) VALUES (?, ?, ?)")
            .bind(channel_id as i64)
            .bind(user_a as i64)
            .bind(user_b as i64)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(channel_id)
    }

    /// Channels visible to `user_id`, in id order: every non-dm channel, plus
    /// the dm channels the user participates in (M6). A dm channel is never
    /// leaked to a non-participant.
    pub async fn list_channels(&self, user_id: UserId) -> Result<Vec<ChannelInfo>> {
        let rows = sqlx::query(
            "SELECT c.id, c.kind, c.name, \
             CASE WHEN c.kind = 'dm' THEN \
                 (SELECT CASE WHEN d.user_a = ? THEN d.user_b ELSE d.user_a END \
                    FROM dm_channels d WHERE d.channel_id = c.id) \
             END AS peer \
             FROM channels c \
             WHERE c.kind != 'dm' \
                OR EXISTS (SELECT 1 FROM dm_channels d \
                           WHERE d.channel_id = c.id AND (d.user_a = ? OR d.user_b = ?)) \
             ORDER BY id ASC",
        )
        .bind(user_id as i64)
        .bind(user_id as i64)
        .bind(user_id as i64)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .iter()
            .map(|row| ChannelInfo {
                id: row.get::<i64, _>("id") as u64,
                kind: ChannelKind::from_stored(&row.get::<String, _>("kind")),
                name: row.get::<Option<String>, _>("name"),
                peer: row.get::<Option<i64>, _>("peer").map(|p| p as UserId),
            })
            .collect())
    }

    /// Whether `user_id` may access `channel_id`'s messages: true for any
    /// non-dm channel, and for a dm channel only if the user is one of its two
    /// participants. A missing channel is not accessible.
    pub async fn can_access_channel(&self, user_id: UserId, channel_id: ChannelId) -> Result<bool> {
        let row = sqlx::query(
            "SELECT (c.kind != 'dm' OR EXISTS ( \
                SELECT 1 FROM dm_channels d \
                WHERE d.channel_id = c.id AND (d.user_a = ? OR d.user_b = ?) \
             )) AS allowed \
             FROM channels c WHERE c.id = ?",
        )
        .bind(user_id as i64)
        .bind(user_id as i64)
        .bind(channel_id as i64)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row
            .map(|r| r.get::<i64, _>("allowed") != 0)
            .unwrap_or(false))
    }

    /// The two participants of `channel_id` if it is a dm channel, else `None`.
    /// Used to route dm message events (and dm discovery) only to the pair —
    /// the global event broadcast would otherwise leak dm metadata to every
    /// subscriber.
    pub async fn dm_participants(&self, channel_id: ChannelId) -> Result<Option<(UserId, UserId)>> {
        let row = sqlx::query("SELECT user_a, user_b FROM dm_channels WHERE channel_id = ?")
            .bind(channel_id as i64)
            .fetch_optional(&self.pool)
            .await?;
        Ok(row.map(|r| {
            (
                r.get::<i64, _>("user_a") as UserId,
                r.get::<i64, _>("user_b") as UserId,
            )
        }))
    }

    /// Assign `position_seq`/`revision_seq`, insert the message, and bump the
    /// channel counters — all in one transaction so the counters stay monotonic.
    pub async fn create_message(
        &self,
        channel_id: ChannelId,
        author: UserId,
        content: &str,
    ) -> Result<Message> {
        let now = now_millis();
        let mut tx = self.pool.begin().await?;

        let row =
            sqlx::query("SELECT next_position_seq, next_revision_seq FROM channels WHERE id = ?")
                .bind(channel_id as i64)
                .fetch_one(&mut *tx)
                .await
                .context("channel not found")?;
        let position_seq: i64 = row.get("next_position_seq");
        let revision_seq: i64 = row.get("next_revision_seq");

        let message_id = sqlx::query(
            "INSERT INTO messages (channel_id, author, position_seq, revision_seq, content, created_at) \
             VALUES (?, ?, ?, ?, ?, ?)",
        )
        .bind(channel_id as i64)
        .bind(author as i64)
        .bind(position_seq)
        .bind(revision_seq)
        .bind(content)
        .bind(now)
        .execute(&mut *tx)
        .await?
        .last_insert_rowid();

        sqlx::query(
            "UPDATE channels SET next_position_seq = ?, next_revision_seq = ? WHERE id = ?",
        )
        .bind(position_seq + 1)
        .bind(revision_seq + 1)
        .bind(channel_id as i64)
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;

        Ok(Message {
            id: message_id as u64,
            channel_id,
            author,
            position_seq: position_seq as u64,
            revision_seq: revision_seq as u64,
            content: content.to_string(),
            created_at: now,
            edited_at: None,
        })
    }

    /// Folded current messages ordered by `position_seq` ascending. A
    /// `before_position` of 0 means "the latest page"; otherwise only messages
    /// strictly before that seq.
    pub async fn get_history(
        &self,
        channel_id: ChannelId,
        before_position: PositionSeq,
        limit: u32,
    ) -> Result<Vec<Message>> {
        let bound = if before_position == 0 {
            i64::MAX
        } else {
            before_position as i64
        };
        let rows = sqlx::query(
            "SELECT id, channel_id, author, position_seq, revision_seq, content, created_at, edited_at \
             FROM messages \
             WHERE channel_id = ? AND deleted_at IS NULL AND position_seq < ? \
             ORDER BY position_seq DESC LIMIT ?",
        )
        .bind(channel_id as i64)
        .bind(bound)
        .bind(limit as i64)
        .fetch_all(&self.pool)
        .await?;

        let mut messages: Vec<Message> = rows.iter().map(row_to_message).collect();
        messages.reverse();
        Ok(messages)
    }

    /// Messages changed (created/edited/deleted) since `after_revision`, plus the
    /// channel's current revision so the client can advance its cursor.
    pub async fn get_gapfill(
        &self,
        channel_id: ChannelId,
        after_revision: RevisionSeq,
    ) -> Result<(Vec<Change>, RevisionSeq)> {
        let current: i64 = sqlx::query("SELECT next_revision_seq FROM channels WHERE id = ?")
            .bind(channel_id as i64)
            .fetch_one(&self.pool)
            .await?
            .get("next_revision_seq");

        let rows = sqlx::query(
            "SELECT id, channel_id, author, position_seq, revision_seq, content, created_at, edited_at, deleted_at \
             FROM messages \
             WHERE channel_id = ? AND revision_seq > ? \
             ORDER BY revision_seq ASC",
        )
        .bind(channel_id as i64)
        .bind(after_revision as i64)
        .fetch_all(&self.pool)
        .await?;

        let mut changes = Vec::with_capacity(rows.len());
        for row in &rows {
            let deleted_at: Option<i64> = row.get("deleted_at");
            if deleted_at.is_some() {
                changes.push(Change::Deleted {
                    message_id: row.get::<i64, _>("id") as u64,
                    position_seq: row.get::<i64, _>("position_seq") as u64,
                    revision_seq: row.get::<i64, _>("revision_seq") as u64,
                });
            } else {
                changes.push(Change::Upserted(Box::new(row_to_message(row))));
            }
        }

        // The latest assigned revision is one less than the next-to-assign counter.
        Ok((changes, (current - 1).max(0) as u64))
    }

    pub async fn update_last_read(
        &self,
        user_id: UserId,
        channel_id: ChannelId,
        position_seq: PositionSeq,
    ) -> Result<()> {
        sqlx::query(
            "INSERT INTO last_read (user_id, channel_id, position_seq) VALUES (?, ?, ?) \
             ON CONFLICT(user_id, channel_id) DO UPDATE SET position_seq = excluded.position_seq",
        )
        .bind(user_id as i64)
        .bind(channel_id as i64)
        .bind(position_seq as i64)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// The user's last-read seq for a channel, if they have read anything.
    pub async fn get_last_read(
        &self,
        user_id: UserId,
        channel_id: ChannelId,
    ) -> Result<Option<PositionSeq>> {
        let row =
            sqlx::query("SELECT position_seq FROM last_read WHERE user_id = ? AND channel_id = ?")
                .bind(user_id as i64)
                .bind(channel_id as i64)
                .fetch_optional(&self.pool)
                .await?;
        Ok(row.map(|r| r.get::<i64, _>("position_seq") as u64))
    }

    /// Per-channel sync summary for `user_id`: each channel's latest assigned
    /// `position_seq` and the user's last-read seq (if any). Sent on (re)connect
    /// so a client can show unread indicators without fetching every channel's
    /// history (DESIGN.md -> Sync). `latest_position` is the next-to-assign
    /// counter minus one, so a channel with no messages reports 0.
    pub async fn channel_summaries(&self, user_id: UserId) -> Result<Vec<ChannelSummary>> {
        let rows = sqlx::query(
            "SELECT c.id AS channel_id, \
                    c.next_position_seq - 1 AS latest_position, \
                    lr.position_seq AS last_read \
             FROM channels c \
             LEFT JOIN last_read lr ON lr.channel_id = c.id AND lr.user_id = ? \
             WHERE c.kind != 'dm' \
                OR EXISTS (SELECT 1 FROM dm_channels d \
                           WHERE d.channel_id = c.id AND (d.user_a = ? OR d.user_b = ?)) \
             ORDER BY c.id ASC",
        )
        .bind(user_id as i64)
        .bind(user_id as i64)
        .bind(user_id as i64)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .iter()
            .map(|row| ChannelSummary {
                channel_id: row.get::<i64, _>("channel_id") as u64,
                latest_position: row.get::<i64, _>("latest_position") as u64,
                last_read: row.get::<Option<i64>, _>("last_read").map(|v| v as u64),
            })
            .collect())
    }
}

fn row_to_message(row: &SqliteRow) -> Message {
    Message {
        id: row.get::<i64, _>("id") as u64,
        channel_id: row.get::<i64, _>("channel_id") as u64,
        author: row.get::<i64, _>("author") as u64,
        position_seq: row.get::<i64, _>("position_seq") as u64,
        revision_seq: row.get::<i64, _>("revision_seq") as u64,
        content: row.get::<Option<String>, _>("content").unwrap_or_default(),
        created_at: row.get("created_at"),
        edited_at: row.get("edited_at"),
    }
}

fn row_to_invite(row: &SqliteRow) -> InviteInfo {
    InviteInfo {
        code: row.get("code"),
        creator: row.get::<i64, _>("creator") as u64,
        created_at: row.get("created_at"),
        expires_at: row.get("expires_at"),
        max_uses: row.get::<Option<i64>, _>("max_uses").map(|m| m as u32),
        uses: row.get::<i64, _>("uses") as u32,
    }
}

/// Take an online, consistent snapshot of the database at `db_url` into the
/// file `dest`, using SQLite's `VACUUM INTO`. Safe to run while the server is
/// serving: it reads a consistent snapshot and leaves the source untouched.
/// The source is opened without running migrations, so taking a backup never
/// mutates the database it snapshots.
pub async fn backup(db_url: &str, dest: &str) -> Result<()> {
    let options = SqliteConnectOptions::from_str(db_url)
        .with_context(|| format!("invalid SQLite URL: {db_url}"))?
        .create_if_missing(false);
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(options)
        .await
        .with_context(|| format!("open database for backup: {db_url}"))?;
    // VACUUM INTO takes the file name as a literal rather than a bound
    // parameter. Doubling any single quotes in the path keeps the statement
    // well-formed and cannot let the path break out of the string literal, so
    // the formatted SQL is safe to assert.
    let escaped = dest.replace('\'', "''");
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!("VACUUM INTO '{escaped}'")))
        .execute(&pool)
        .await
        .with_context(|| format!("write backup to {dest}"))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn test_db() -> (tempfile::TempDir, Db) {
        let tmp = tempfile::tempdir().unwrap();
        let db = Db::connect(&format!("sqlite://{}", tmp.path().join("t.db").display()))
            .await
            .unwrap();
        (tmp, db)
    }

    #[tokio::test]
    async fn is_muted_on_a_fresh_db_is_false() {
        let (_tmp, db) = test_db().await;
        assert!(!db.is_muted(1).await.unwrap(), "fresh db: nobody is muted");
    }

    #[tokio::test]
    async fn is_muted_after_a_mute_is_true() {
        let (_tmp, db) = test_db().await;
        // FKs are enforced, so the muter and the mutees must be real users
        // (each rooted at a real device row).
        for id in [1i64, 7] {
            let key = vec![id as u8; 4];
            sqlx::query("INSERT INTO devices (public_key, registered_at) VALUES (?, 0)")
                .bind(&key)
                .execute(db.pool())
                .await
                .unwrap();
            sqlx::query("INSERT INTO users (id, root_device_key, created_at) VALUES (?, ?, 0)")
                .bind(id)
                .bind(&key)
                .execute(db.pool())
                .await
                .unwrap();
        }
        db.mute_user(7, 1, Some(60_000)).await.unwrap();
        assert!(db.is_muted(7).await.unwrap(), "muted user is muted");
        assert!(!db.is_muted(8).await.unwrap(), "other user is not");
    }

    fn all_migration_versions() -> Vec<i64> {
        MIGRATIONS.iter().map(|m| m.version).collect()
    }

    async fn recorded_versions(db: &Db) -> Vec<i64> {
        sqlx::query_scalar("SELECT version FROM schema_migrations ORDER BY version")
            .fetch_all(db.pool())
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn a_fresh_db_records_every_migration() {
        let (_tmp, db) = test_db().await;
        assert_eq!(
            recorded_versions(&db).await,
            all_migration_versions(),
            "a fresh db applies every migration"
        );
        // The 0002 effect is real, not merely recorded: the column is usable.
        sqlx::query("SELECT handle FROM users LIMIT 1")
            .fetch_all(db.pool())
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn a_legacy_db_is_baselined_not_re_migrated() {
        let tmp = tempfile::tempdir().unwrap();
        let url = format!("sqlite://{}", tmp.path().join("legacy.db").display());
        // Create a database, then strip its version table — what a database
        // predating the migration system looks like: the schema is present, but
        // nothing is recorded.
        let first = Db::connect(&url).await.unwrap();
        sqlx::raw_sql("DROP TABLE schema_migrations")
            .execute(first.pool())
            .await
            .unwrap();
        // Reconnecting must baseline (record the versions) without re-running —
        // in particular the 0002 ALTER must not fail on the existing column.
        let db = Db::connect(&url).await.unwrap();
        assert_eq!(
            recorded_versions(&db).await,
            all_migration_versions(),
            "a legacy db baselines at the latest"
        );
    }

    #[tokio::test]
    async fn reconnecting_applies_nothing_new() {
        let tmp = tempfile::tempdir().unwrap();
        let url = format!("sqlite://{}", tmp.path().join("t.db").display());
        let _first = Db::connect(&url).await.unwrap();
        // A second connect must not re-run 0002 (its ALTER would fail on the
        // now-existing column) and must leave the recorded versions intact.
        let db = Db::connect(&url).await.unwrap();
        assert_eq!(recorded_versions(&db).await, all_migration_versions());
    }

    #[tokio::test]
    async fn the_pool_runs_in_wal_mode() {
        let (_tmp, db) = test_db().await;
        let mode: String = sqlx::query_scalar("PRAGMA journal_mode")
            .fetch_one(db.pool())
            .await
            .unwrap();
        assert_eq!(mode.to_lowercase(), "wal", "the database runs in WAL mode");
    }

    #[tokio::test]
    async fn a_backup_captures_committed_data() {
        let tmp = tempfile::tempdir().unwrap();
        let url = format!("sqlite://{}", tmp.path().join("t.db").display());
        let db = Db::connect(&url).await.unwrap();
        // A row committed right before the snapshot. With a write this small
        // the WAL is not auto-checkpointed, so this also proves the snapshot
        // reads WAL-committed state rather than only the main database file.
        sqlx::query(
            "INSERT INTO roles (name, position, permissions, created_at) \
             VALUES ('snapshot-probe', 7, 0, 0)",
        )
        .execute(db.pool())
        .await
        .unwrap();

        let backup_path = tmp.path().join("backup.db");
        backup(&url, backup_path.to_str().unwrap()).await.unwrap();

        // Open the snapshot on its own and confirm the row came across.
        let snapshot = Db::connect(backup_path.to_str().unwrap()).await.unwrap();
        let found: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM roles WHERE name = 'snapshot-probe'")
                .fetch_one(snapshot.pool())
                .await
                .unwrap();
        assert_eq!(found, 1, "the backup captured the committed row");
    }
}
