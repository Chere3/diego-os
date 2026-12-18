-- Diego OS: esquema inicial.
-- Supone que existen los roles dos_writer y dos_reader (los crea bootstrap, con contraseñas de 1Password).
-- El dueño de los objetos es el rol que ejecuta la migración (dos_owner en producción).

CREATE TABLE sources (
    source            text PRIMARY KEY,
    domain            text NOT NULL,
    enabled           boolean NOT NULL DEFAULT true,
    expected_every    interval NOT NULL,
    stale_after       interval NOT NULL,
    last_attempt_at   timestamptz,
    last_success_at   timestamptz,
    last_event_ts     timestamptz,
    status            text NOT NULL DEFAULT 'never_run'
                      CHECK (status IN ('never_run', 'ok', 'failed', 'stale', 'disabled')),
    last_error_class  text,
    manual_action     text,
    adapter_version   text
);

CREATE TABLE events (
    id           text PRIMARY KEY,
    ts           timestamptz NOT NULL,
    local_date   date NOT NULL,
    ingested_at  timestamptz NOT NULL DEFAULT now(),
    updated_at   timestamptz NOT NULL DEFAULT now(),
    source       text NOT NULL REFERENCES sources(source),
    domain       text NOT NULL CHECK (domain IN
                 ('salud', 'aprendizaje', 'finanzas', 'atencion', 'habitos', 'agenda', 'carrera', 'entorno')),
    type         text NOT NULL,
    source_id    text NOT NULL,
    data         jsonb NOT NULL,
    data_hash    text NOT NULL,
    deleted_at   timestamptz,
    provenance   jsonb NOT NULL,
    CONSTRAINT events_natural_key UNIQUE (source, type, source_id)
);
CREATE INDEX events_domain_type_ts ON events (domain, type, ts);
CREATE INDEX events_local_date_domain ON events (local_date, domain);
CREATE INDEX events_source_ts ON events (source, ts);

CREATE TABLE adapter_runs (
    run_id       uuid PRIMARY KEY,
    source       text NOT NULL REFERENCES sources(source),
    started_at   timestamptz NOT NULL DEFAULT now(),
    finished_at  timestamptz,
    status       text NOT NULL DEFAULT 'running' CHECK (status IN ('running', 'ok', 'failed')),
    seen         integer NOT NULL DEFAULT 0,
    inserted     integer NOT NULL DEFAULT 0,
    updated      integer NOT NULL DEFAULT 0,
    unchanged    integer NOT NULL DEFAULT 0,
    deleted      integer NOT NULL DEFAULT 0,
    error_class  text,
    window_from  timestamptz,
    window_to    timestamptz
);
CREATE INDEX adapter_runs_source_started ON adapter_runs (source, started_at DESC);

CREATE TABLE metrics_monthly (
    month        date NOT NULL CHECK (extract(day FROM month) = 1),
    metric       text NOT NULL,
    value        numeric,
    unit         text NOT NULL,
    n_days       integer NOT NULL,
    goal         jsonb NOT NULL DEFAULT '{}'::jsonb,
    trend        jsonb NOT NULL DEFAULT '{}'::jsonb,
    inputs_hash  text NOT NULL,
    computed_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (month, metric)
);

CREATE TABLE monthly_cards (
    month         date PRIMARY KEY CHECK (extract(day FROM month) = 1),
    card          jsonb NOT NULL,
    text          text NOT NULL,
    generated_at  timestamptz NOT NULL DEFAULT now(),
    delivered_at  timestamptz
);

INSERT INTO sources (source, domain, expected_every, stale_after, manual_action) VALUES
    ('fitbit',      'salud',       interval '12 hours', interval '36 hours', NULL),
    ('diego_money', 'finanzas',    interval '12 hours', interval '8 days',   NULL),
    ('tenaz',       'aprendizaje', interval '1 hour',   interval '48 hours', NULL);

-- Permisos. Escritor: sin DELETE ni TRUNCATE en ninguna tabla. Lector: solo SELECT.
GRANT SELECT, INSERT, UPDATE ON events, adapter_runs TO dos_writer;
GRANT SELECT, UPDATE ON sources TO dos_writer;
GRANT SELECT, INSERT, UPDATE ON metrics_monthly, monthly_cards TO dos_writer;
GRANT SELECT ON sources, events, adapter_runs, metrics_monthly, monthly_cards TO dos_reader;
