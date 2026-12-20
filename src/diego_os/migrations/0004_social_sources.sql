-- Diego OS: optional sources from the "centralize everything" phase (2026-12-13), social domain.
-- linkedin: daily KPIs written by the LinkedIn Director (~/linkedin/metrics/days/<day>/kpi.json).
-- whatsapp_bot: only daily COUNTS from the WhatsApp bot ledger; never content, contacts or names.

INSERT INTO sources (source, domain, expected_every, stale_after, enabled, manual_action) VALUES
    ('linkedin',     'social', interval '12 hours', interval '72 hours', true, NULL),
    ('whatsapp_bot', 'social', interval '12 hours', interval '96 hours', true, NULL)
ON CONFLICT (source) DO NOTHING;
