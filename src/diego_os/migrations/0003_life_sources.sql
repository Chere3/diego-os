-- Diego OS: whole-life sources (centralize everything, 2026-12-13).
-- New domains: hogar (desk energy), rutina (alarm, bedroom, pump), social (LinkedIn, later).
-- Every new source shows up in get_source_status right away; the ones that have not run stay in never_run
-- (the watchdog does not alert on them) and Tivra stays disabled until its read-only MCP exists.

ALTER TABLE events DROP CONSTRAINT events_domain_check;
ALTER TABLE events ADD CONSTRAINT events_domain_check CHECK (domain IN
    ('salud', 'aprendizaje', 'finanzas', 'atencion', 'habitos', 'agenda', 'carrera', 'entorno',
     'hogar', 'rutina', 'social'));

INSERT INTO sources (source, domain, expected_every, stale_after, enabled, manual_action) VALUES
    -- Balances, cards, loans and budgets: one snapshot per day (the day's last run wins).
    ('diego_money_balances', 'finanzas', interval '12 hours', interval '36 hours', true, NULL),
    -- The Oral-B cloud fills when the phone syncs: days without new sessions are normal.
    ('oralb',                'salud',    interval '12 hours', interval '96 hours', true, NULL),
    ('kasa_energy',          'hogar',    interval '12 hours', interval '36 hours', true, NULL),
    -- The alarm only exists on weekdays: a long weekend is 72-96 h without a file.
    ('smart_wake',           'rutina',   interval '12 hours', interval '96 hours', true, NULL),
    ('bedroom_ops',          'rutina',   interval '12 hours', interval '72 hours', true, NULL),
    ('hidro',                'rutina',   interval '12 hours', interval '72 hours', true, NULL),
    -- Applications do not arrive every day.
    ('career_ops',           'carrera',  interval '12 hours', interval '14 days',  true, NULL),
    ('tivra',                'atencion', interval '12 hours', interval '36 hours', false,
     'Bloqueado: tivra-server no expone lectura. Falta el MCP de solo lectura (~/proyectos/tivra-readonly-mcp-encargo.md).')
ON CONFLICT (source) DO NOTHING;
