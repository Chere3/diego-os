-- Diego OS: the agents module (docs/diego-os/17-agents.md). New domain `desarrollo` (development): agentic usage
-- (Claude Code, Codex, Antigravity, Hermes) and project activity (commits, T3 Code runs), DAILY AGGREGATES only, written by
-- adapters/agents.py from the collector's sanitized snapshots. Never prompts, thread/PR titles, commit subjects or tokens.
-- The family door never sees this domain (family.py HIDDEN_DOMAINS / HIDDEN_SOURCES).

ALTER TABLE events DROP CONSTRAINT events_domain_check;
ALTER TABLE events ADD CONSTRAINT events_domain_check CHECK (domain IN
    ('salud', 'aprendizaje', 'finanzas', 'atencion', 'habitos', 'agenda', 'carrera', 'entorno',
     'hogar', 'rutina', 'social', 'desarrollo'));

-- Runs in the sync job (twice a day); the collector refreshes the snapshots every 5 minutes. A stale snapshot makes the run
-- fail (the watchdog then reports the source), so a stopped collector is never silent.
INSERT INTO sources (source, domain, expected_every, stale_after, enabled, manual_action) VALUES
    ('agents', 'desarrollo', interval '12 hours', interval '36 hours', true, NULL)
ON CONFLICT (source) DO NOTHING;
