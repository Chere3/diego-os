-- Diego OS: fuentes opcionales de la fase "centralizar todo" (2026-12-13), dominio social.
-- linkedin: KPIs diarios que escribe el Director de LinkedIn (~/linkedin/metrics/days/<día>/kpi.json).
-- whatsapp_bot: solo CONTEOS diarios del ledger del bot de WhatsApp; nunca contenido, contactos ni nombres.

INSERT INTO sources (source, domain, expected_every, stale_after, enabled, manual_action) VALUES
    ('linkedin',     'social', interval '12 hours', interval '72 hours', true, NULL),
    ('whatsapp_bot', 'social', interval '12 hours', interval '96 hours', true, NULL)
ON CONFLICT (source) DO NOTHING;
