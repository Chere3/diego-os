-- Diego OS: fuentes de la vida completa (centralizar todo, 2026-12-13).
-- Dominios nuevos: hogar (energía del escritorio), rutina (alarma, cuarto, bomba), social (LinkedIn, más adelante).
-- Cada fuente nueva aparece en get_source_status desde ya; las que no han corrido quedan en never_run
-- (el vigilante no avisa por ellas) y Tivra queda deshabilitada hasta que exista su MCP de solo lectura.

ALTER TABLE events DROP CONSTRAINT events_domain_check;
ALTER TABLE events ADD CONSTRAINT events_domain_check CHECK (domain IN
    ('salud', 'aprendizaje', 'finanzas', 'atencion', 'habitos', 'agenda', 'carrera', 'entorno',
     'hogar', 'rutina', 'social'));

INSERT INTO sources (source, domain, expected_every, stale_after, enabled, manual_action) VALUES
    -- Saldos, tarjetas, préstamos y presupuestos: una foto por día (la última corrida del día gana).
    ('diego_money_balances', 'finanzas', interval '12 hours', interval '36 hours', true, NULL),
    -- La nube de Oral-B se llena cuando el teléfono sincroniza: días sin sesiones nuevas son normales.
    ('oralb',                'salud',    interval '12 hours', interval '96 hours', true, NULL),
    ('kasa_energy',          'hogar',    interval '12 hours', interval '36 hours', true, NULL),
    -- La alarma solo existe en días hábiles: un fin de semana largo son 72-96 h sin archivo.
    ('smart_wake',           'rutina',   interval '12 hours', interval '96 hours', true, NULL),
    ('bedroom_ops',          'rutina',   interval '12 hours', interval '72 hours', true, NULL),
    ('hidro',                'rutina',   interval '12 hours', interval '72 hours', true, NULL),
    -- Las postulaciones no llegan todos los días.
    ('career_ops',           'carrera',  interval '12 hours', interval '14 days',  true, NULL),
    ('tivra',                'atencion', interval '12 hours', interval '36 hours', false,
     'Bloqueado: tivra-server no expone lectura. Falta el MCP de solo lectura (~/proyectos/tivra-readonly-mcp-encargo.md).')
ON CONFLICT (source) DO NOTHING;
