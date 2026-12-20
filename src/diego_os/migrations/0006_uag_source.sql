-- Diego OS: uag_canvas source (aprendizaje domain). UAG assignments, submissions and published grades
-- from the Canvas REST API (GET only, fixed host/path/query allowlist). Runs every 12 h in the adapters job
-- under landlock_exec; the data goes stale after 36 h (daily heartbeat uag_sync_day, with max_ts capped
-- at now so future due dates do not freeze the alarm). Until it has run it stays in never_run.

INSERT INTO sources (source, domain, expected_every, stale_after, enabled, manual_action) VALUES
    ('uag_canvas', 'aprendizaje', interval '12 hours', interval '36 hours', true, NULL)
ON CONFLICT (source) DO NOTHING;
