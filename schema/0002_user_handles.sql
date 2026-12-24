-- Phase 4: per-user display handles. NULL until the user sets one; the server
-- serves handles to clients on connect (Frame::HandlesReceived) and broadcasts
-- changes (Event::HandleChanged). Applied idempotently after 0001: on a
-- database that already has the column the ALTER errors and db.rs ignores it.
ALTER TABLE users ADD COLUMN handle TEXT;