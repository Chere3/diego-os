-- Diego OS: fuente uag_canvas (dominio aprendizaje). Actividades, entregas y calificaciones publicadas de UAG
-- desde la API REST de Canvas (solo GET, allowlist fija de host/ruta/query). Corre cada 12 h en el job de
-- adaptadores bajo landlock_exec; el dato envejece a las 36 h (latido diario uag_sync_day, con max_ts acotado
-- a ahora para que fechas límite futuras no congelen la alarma). Mientras no haya corrido queda en never_run.

INSERT INTO sources (source, domain, expected_every, stale_after, enabled, manual_action) VALUES
    ('uag_canvas', 'aprendizaje', interval '12 hours', interval '36 hours', true, NULL)
ON CONFLICT (source) DO NOTHING;
