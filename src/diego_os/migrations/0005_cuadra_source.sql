-- Diego OS: fuente cuadra (dominio finanzas). Renglones de estados de cuenta CONCILIADOS del libro SQLite de
-- cuadra (github Chere3/cuadra), leídos con mode=ro. Con ellos diego_money calcula charged_at (regla v1).
-- Los estados llegan a mano una vez al mes: el adaptador corre cada 12 h (lee todo el libro) y el dato
-- envejece a los 45 días. Mientras no haya corrido queda en never_run (el vigilante no avisa por ella).
-- Sin cambios en events: los campos nuevos de diego_money (charged_at, posted_at, charge_match) van en data.

INSERT INTO sources (source, domain, expected_every, stale_after, enabled, manual_action) VALUES
    ('cuadra', 'finanzas', interval '12 hours', interval '45 days', true, NULL)
ON CONFLICT (source) DO NOTHING;
