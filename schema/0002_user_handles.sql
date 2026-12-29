-- Phase 4: per-user display handles. NULL until the user sets one; the server
-- serves handles to clients on connect (Frame::HandlesReceived) and broadcasts
-- changes (Event::HandleChanged). Applied exactly once by the migration runner
-- (version 2); a database that already carries the column is baselined past it.
ALTER TABLE users ADD COLUMN handle TEXT;