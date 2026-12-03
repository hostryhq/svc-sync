-- Review RM2 (expand step). An alert records the stream it concerns so the alert list can be narrowed to the reader's outlets.
-- Alerts written before this stay with an empty stream, which only an all-outlets reader sees (the conservative default).
-- Rollback: ALTER TABLE alerts DROP COLUMN stream (the application of the previous release ignores the column).
ALTER TABLE alerts ADD COLUMN stream TEXT NOT NULL DEFAULT '';
