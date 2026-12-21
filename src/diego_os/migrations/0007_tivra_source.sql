-- Diego OS: the tivra source goes live (atencion domain). A daily adapter (adapters/tivra.py) stores one
-- `attention_day` event per local day with AGGREGATES ONLY (no app, domain or title), read from the dashboard API's
-- owner-only Tivra keys. 0003 registered it disabled ("tivra-server exposes no read"): that is no longer true.
-- Runs every 12 h in the adapters job; the data goes stale after 36 h. Until it has run it stays in never_run.
-- A locked or unmirrored Tivra emits no event for that day (a gap, never zeros).

UPDATE sources SET enabled = true, manual_action = NULL WHERE source = 'tivra';
