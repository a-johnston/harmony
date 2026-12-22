//! Access-control permissions (M5).
//!
//! The permission model is deliberately small and pure: a role carries a set of
//! permission bits, a user's effective permissions are the union across their
//! roles, and the `ADMIN` bit overrides every check (DESIGN.md ->
//! Administration). Nothing here touches storage or the network — the server
//! loads a user's roles, folds them into a [`Permissions`], and asks
//! [`allows`] before acting. Keeping the evaluation isolated makes the
//! security-critical decision testable on its own.
//!
//! Permissions are a `u64` bit mask so they serialize to a single SQLite
//! `INTEGER` and travel cheaply on the wire; the named constants live in
//! [`perms`] so call sites never touch bare bits.

/// The individual permissions, as bits in a mask.
///
/// Server-wide actions and per-channel actions share one space; the split is
/// only about *when* a check happens, not which bits exist. See DESIGN.md ->
/// Administration for what each gates.
pub mod perms {
    /// Overrides every permission check. Held by the single server admin.
    pub const ADMIN: u64 = 1 << 0;
    /// Modify role permissions (edit-below-highest applies).
    pub const MANAGE_ROLES: u64 = 1 << 1;
    /// Create / modify / remove channels.
    pub const MANAGE_CHANNELS: u64 = 1 << 2;
    /// Kick / ban / mute users.
    pub const MODERATE: u64 = 1 << 3;
    /// Send direct messages to users within the server.
    pub const SEND_DMS: u64 = 1 << 4;
    /// Create / invalidate invites.
    pub const CREATE_INVITES: u64 = 1 << 5;
    /// Upload files / media (max filesize is a separate role attribute).
    pub const UPLOAD: u64 = 1 << 6;

    /// See a channel.
    pub const VIEW_CHANNEL: u64 = 1 << 7;
    /// Send and read messages in a text channel.
    pub const SEND_MESSAGES: u64 = 1 << 8;
    /// Join a voice channel.
    pub const CONNECT: u64 = 1 << 9;
    /// Speak in a voice channel.
    pub const SPEAK: u64 = 1 << 10;
}

/// A set of permission bits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Hash)]
pub struct Permissions(u64);

impl Permissions {
    /// No permissions.
    pub const EMPTY: Self = Self(0);
    /// Every permission (including [`perms::ADMIN`]).
    pub const ALL: Self = Self(u64::MAX);

    /// Every permission defined in [`perms`], as a set. This is what the seeded
    /// `admin` role carries; unlike [`Permissions::ALL`] it leaves the undefined
    /// high bits clear, so the mask stays a positive `i64` in SQLite.
    pub const DEFINED: Self = Self::from_bits(
        perms::ADMIN
            | perms::MANAGE_ROLES
            | perms::MANAGE_CHANNELS
            | perms::MODERATE
            | perms::SEND_DMS
            | perms::CREATE_INVITES
            | perms::UPLOAD
            | perms::VIEW_CHANNEL
            | perms::SEND_MESSAGES
            | perms::CONNECT
            | perms::SPEAK,
    );

    /// Wrap a raw bit mask.
    pub const fn from_bits(bits: u64) -> Self {
        Self(bits)
    }

    /// The raw bit mask.
    pub const fn bits(self) -> u64 {
        self.0
    }

    /// True if no bits are set.
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// True if every bit of `bit` is set.
    pub const fn has(self, bit: u64) -> bool {
        self.0 & bit == bit
    }

    /// True if every bit of `other` is set.
    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }

    /// Union of two sets.
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Add a single bit.
    pub const fn insert(self, bit: u64) -> Self {
        Self(self.0 | bit)
    }

    /// Remove a single bit.
    pub const fn remove(self, bit: u64) -> Self {
        Self(self.0 & !bit)
    }
}

impl std::ops::BitOr for Permissions {
    type Output = Self;
    fn bitor(self, rhs: Self) -> Self {
        self.union(rhs)
    }
}

impl From<u64> for Permissions {
    fn from(bits: u64) -> Self {
        Self::from_bits(bits)
    }
}

impl From<Permissions> for u64 {
    fn from(p: Permissions) -> Self {
        p.bits()
    }
}

/// The union of a set of roles' permissions — what a user effectively holds.
pub fn effective<I: IntoIterator<Item = Permissions>>(roles: I) -> Permissions {
    roles
        .into_iter()
        .fold(Permissions::EMPTY, |acc, p| acc.union(p))
}

/// Whether an effective permission set grants `bit`, honoring the admin
/// override: a user holding [`perms::ADMIN`] passes every check.
pub fn allows(effective: Permissions, bit: u64) -> bool {
    effective.has(perms::ADMIN) || effective.has(bit)
}

/// Whether a user whose highest role sits at `highest` may modify a role at
/// `target`. The edit-below-highest rule (DESIGN.md -> Administration): only
/// roles *strictly below* the editor's highest role, which excludes their own
/// highest role and the admin's. Callers first establish the editor holds
/// [`perms::MANAGE_ROLES`] (or [`perms::ADMIN`], which overrides this too).
pub fn can_edit_role(highest: i64, target: i64) -> bool {
    target < highest
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn union_accumulates_across_roles() {
        let a = Permissions::from_bits(perms::VIEW_CHANNEL | perms::SEND_MESSAGES);
        let b = Permissions::from_bits(perms::CONNECT);
        let eff = effective([a, b]);
        assert!(eff.has(perms::VIEW_CHANNEL));
        assert!(eff.has(perms::SEND_MESSAGES));
        assert!(eff.has(perms::CONNECT));
        assert!(!eff.has(perms::MANAGE_CHANNELS));
    }

    #[test]
    fn empty_effective_grants_nothing() {
        let eff = effective([] as [Permissions; 0]);
        assert!(eff.is_empty());
        assert!(!allows(eff, perms::VIEW_CHANNEL));
    }

    #[test]
    fn admin_overrides_every_check() {
        let admin = Permissions::from_bits(perms::ADMIN);
        assert!(allows(admin, perms::MANAGE_CHANNELS));
        assert!(allows(admin, perms::SPEAK));
        assert!(allows(admin, perms::VIEW_CHANNEL));
        // ...even a bit the admin set does not otherwise carry.
        assert!(admin.has(perms::ADMIN));
        assert!(!admin.has(perms::MANAGE_CHANNELS));
    }

    #[test]
    fn non_admin_still_needs_the_bit() {
        let member = Permissions::from_bits(perms::VIEW_CHANNEL | perms::SEND_MESSAGES);
        assert!(allows(member, perms::VIEW_CHANNEL));
        assert!(!allows(member, perms::MANAGE_CHANNELS));
        assert!(!allows(member, perms::ADMIN));
    }

    #[test]
    fn edit_below_highest_excludes_own_and_admin() {
        // Highest role at position 5.
        assert!(can_edit_role(5, 4), "strictly below is editable");
        assert!(can_edit_role(5, 0), "baseline role is editable");
        assert!(!can_edit_role(5, 5), "own highest is not editable");
        assert!(!can_edit_role(5, 6), "above is not editable");
        assert!(!can_edit_role(5, 99), "admin far above is not editable");
    }

    #[test]
    fn bit_helpers_round_trip() {
        let p = Permissions::EMPTY
            .insert(perms::UPLOAD)
            .insert(perms::CONNECT);
        assert!(p.has(perms::UPLOAD));
        assert!(p.has(perms::CONNECT));
        let p = p.remove(perms::CONNECT);
        assert!(!p.has(perms::CONNECT));
        assert_eq!(Permissions::from(p.bits()), p);
    }
}
