-- Diego OS: cuadra source (finanzas domain). RECONCILED statement lines from cuadra's SQLite ledger
-- (github Chere3/cuadra), read with mode=ro. diego_money uses them to compute charged_at (rule v1).
-- Statements arrive by hand once a month: the adapter runs every 12 h (reads the whole ledger) and the data
-- goes stale after 45 days. Until it has run it stays in never_run (the watchdog does not alert on it).
-- No changes to events: the new diego_money fields (charged_at, posted_at, charge_match) go in data.

INSERT INTO sources (source, domain, expected_every, stale_after, enabled, manual_action) VALUES
    ('cuadra', 'finanzas', interval '12 hours', interval '45 days', true, NULL)
ON CONFLICT (source) DO NOTHING;
