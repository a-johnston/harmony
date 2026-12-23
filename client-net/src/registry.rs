//! The client-side list of servers the user has joined.
//!
//! Harmony has no global directory: a "server" is a single independent
//! deployment — one community, one admin, one database (DESIGN.md) — and
//! joining one is a purely client-side act. The client records where to reach
//! the server and what to call it; the *user* on that server is unrelated to
//! the user on any other server, because the same device presents its identity
//! to each server independently (DESIGN.md -> "each device ... can be used
//! across many different servers").
//!
//! So this is only reachability plus labels. Per-server identity (the user id,
//! display handle, and profile the server associates with this device) is
//! owned by the server and discovered on connect; it is not stored here.
//!
//! Persistence — so the list survives restarts, the way the device does — is
//! the caller's responsibility via [`crate::store`]; this module is the pure
//! structure and its byte form.

use serde::{Deserialize, Serialize};

/// A client-chosen id for a joined-server entry, stable across restarts.
///
/// This labels the client's *record* of a server, not any server-assigned
/// identity: two servers can both assign this device the user id `1` without
/// conflict, because the entry id only distinguishes entries in this list.
pub type ServerEntryId = u64;

/// One server the user has joined.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JoinedServer {
    /// The client-chosen id for this entry.
    pub id: ServerEntryId,
    /// The display name the user gave this server.
    pub name: String,
    /// How to reach the server, interpreted by the transport that connects:
    /// desktop takes a bare `host:port`, web a full `ws://` URL.
    pub address: String,
}

/// The user's joined servers, in join order.
///
/// Empty until the user joins one. Ids are handed out in join order and are
/// not reused, so removing an entry does not disturb the others' ids.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ServerRegistry {
    servers: Vec<JoinedServer>,
    next_id: ServerEntryId,
}

impl ServerRegistry {
    /// An empty registry.
    pub fn new() -> Self {
        Self::default()
    }

    /// The joined servers, in join order.
    pub fn list(&self) -> &[JoinedServer] {
        &self.servers
    }

    /// The entry with id `id`, if this client has joined that server.
    pub fn get(&self, id: ServerEntryId) -> Option<&JoinedServer> {
        self.servers.iter().find(|s| s.id == id)
    }

    /// Join a server: record it under a fresh id and return that id.
    ///
    /// The id is drawn from a monotonic counter, so it is unique within this
    /// registry even after other entries are removed.
    pub fn add(&mut self, name: impl Into<String>, address: impl Into<String>) -> ServerEntryId {
        let id = self.next_id;
        self.next_id += 1;
        self.servers.push(JoinedServer {
            id,
            name: name.into(),
            address: address.into(),
        });
        id
    }

    /// Leave a server: drop its entry and return it, or `None` if the id was
    /// not in the list.
    pub fn remove(&mut self, id: ServerEntryId) -> Option<JoinedServer> {
        let idx = self.servers.iter().position(|s| s.id == id)?;
        Some(self.servers.remove(idx))
    }

    /// The serialized form for persistence (see [`crate::store`]).
    pub fn to_bytes(&self) -> Vec<u8> {
        bincode::serialize(self).expect("a ServerRegistry is always serializable")
    }

    /// Rebuild a registry from [`to_bytes`](Self::to_bytes) output, failing
    /// only if the bytes are malformed.
    pub fn from_bytes(bytes: &[u8]) -> anyhow::Result<Self> {
        Ok(bincode::deserialize(bytes)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_new_registry_is_empty() {
        let r = ServerRegistry::new();
        assert!(r.list().is_empty());
        assert!(r.get(0).is_none());
    }

    #[test]
    fn adding_servers_hands_out_ids_in_join_order() {
        let mut r = ServerRegistry::new();
        let a = r.add("alpha", "127.0.0.1:9000");
        let b = r.add("beta", "127.0.0.1:9001");
        assert_eq!(a, 0);
        assert_eq!(b, 1);
        assert_eq!(r.list().len(), 2);
        assert_eq!(r.get(0).unwrap().name, "alpha");
        assert_eq!(r.get(1).unwrap().address, "127.0.0.1:9001");
    }

    #[test]
    fn removing_a_server_drops_it_and_leaves_the_others() {
        let mut r = ServerRegistry::new();
        r.add("alpha", "a");
        let b = r.add("beta", "b");
        let removed = r.remove(b).expect("beta was present");
        assert_eq!(removed.name, "beta");
        assert!(r.get(b).is_none());
        assert_eq!(r.list().len(), 1);
        assert_eq!(r.get(0).unwrap().name, "alpha");
        // Removing an id that was never joined is a no-op.
        assert!(r.remove(999).is_none());
    }

    #[test]
    fn a_registry_round_trips_through_its_bytes() {
        let mut r = ServerRegistry::new();
        r.add("alpha", "127.0.0.1:9000");
        r.add("beta", "127.0.0.1:9001");
        let restored = ServerRegistry::from_bytes(&r.to_bytes()).expect("round trip");
        assert_eq!(restored, r);
    }

    #[test]
    fn from_bytes_rejects_malformed_input() {
        assert!(ServerRegistry::from_bytes(&[]).is_err());
        assert!(ServerRegistry::from_bytes(&[0xff, 0xff, 0xff]).is_err());
    }
}
