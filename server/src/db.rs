//! SQLite data layer. All query logic lives here, behind this module, so the
//! rest of the server talks to a small set of domain methods rather than SQL.
//!
//! The schema (`schema/0001_init.sql`) is applied idempotently on connect.
//! Sequence numbers and ids are `u64` on the wire but SQLite `INTEGER` (i64)
//! at rest; the casts are isolated to this module.

use std::str::FromStr;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use sqlx::sqlite::{SqliteConnectOptions, SqlitePool, SqliteRow};
use sqlx::Row;

use harmony_permissions::{perms, Permissions};
use harmony_protocol::{
    Change, ChannelId, ChannelInfo, ChannelSummary, Message, PositionSeq, RevisionSeq, UserId,
};

/// The canonical schema, re-applied on every connect (all `IF NOT EXISTS`).
pub const SCHEMA: &str = include_str!("../../schema/0001_init.sql");

fn now_millis() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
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

    /// Connect with explicit options and apply the schema.
    pub async fn from_options(options: SqliteConnectOptions) -> Result<Self> {
        let pool = SqlitePool::connect_with(options)
            .await
            .context("connect SQLite")?;
        sqlx::raw_sql(SCHEMA)
            .execute(&pool)
            .await
            .context("apply schema")?;
        Self::seed_default_roles(&pool).await?;
        Ok(Self { pool })
    }

    /// Seed the default roles (idempotent, matched by name): the baseline
    /// `member` role and the `admin` role. Runs on connect so they exist before
    /// the first user is created — the key-server bootstraps the very first user
    /// as admin, everyone else as a member.
    async fn seed_default_roles(pool: &SqlitePool) -> Result<()> {
        let member =
            Permissions::from_bits(perms::VIEW_CHANNEL | perms::SEND_MESSAGES | perms::CONNECT);
        for (name, position, permissions) in [
            ("member", 0i64, member),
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

    /// Create a channel. (Authorization gating lands with roles in M5; this is
    /// the data-layer operation.) Returns the new channel id.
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

    /// All channels, in id order. Visibility gating lands with roles (M5); until
    /// then every connected user sees every channel.
    pub async fn list_channels(&self) -> Result<Vec<ChannelInfo>> {
        let rows = sqlx::query("SELECT id, kind, name FROM channels ORDER BY id ASC")
            .fetch_all(&self.pool)
            .await?;
        Ok(rows
            .iter()
            .map(|row| ChannelInfo {
                id: row.get::<i64, _>("id") as u64,
                kind: row.get::<String, _>("kind"),
                name: row.get::<Option<String>, _>("name"),
            })
            .collect())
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
             ORDER BY c.id ASC",
        )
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
