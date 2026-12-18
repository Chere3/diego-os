import psycopg
from psycopg import sql

from diego_os.bootstrap import bootstrap_sql, scram_verifier


def test_verifier_format_and_salt():
    v = scram_verifier("abc", salt=b"0" * 16)
    assert v.startswith("SCRAM-SHA-256$4096:MDAwMDAwMDAwMDAwMDAwMA==$")
    assert "abc" not in v
    assert scram_verifier("abc") != scram_verifier("abc")  # sal aleatoria


def test_postgres_accepts_client_side_verifier(role_dsns):
    """El verificador calculado aquí funciona con el login SCRAM real de Postgres."""
    with psycopg.connect(role_dsns["admin"], autocommit=True) as conn:
        conn.execute("DROP ROLE IF EXISTS dos_scram_probe")
        conn.execute(sql.SQL("CREATE ROLE dos_scram_probe LOGIN PASSWORD {}").format(
            sql.Literal(scram_verifier("probe-password-123"))))
        stored = conn.execute("SELECT rolpassword FROM pg_authid WHERE rolname = 'dos_scram_probe'").fetchone()[0]
    assert stored.startswith("SCRAM-SHA-256$")
    probe = psycopg.conninfo.make_conninfo(role_dsns["admin"], user="dos_scram_probe", password="probe-password-123")
    with psycopg.connect(probe) as conn:
        assert conn.execute("SELECT current_user").fetchone()[0] == "dos_scram_probe"
    with psycopg.connect(role_dsns["admin"], autocommit=True) as conn:
        conn.execute("DROP ROLE dos_scram_probe")


def test_bootstrap_sql_has_no_plaintext_and_is_idempotent_shape():
    cluster, inner = bootstrap_sql({r: scram_verifier("s3cret-" + r) for r in ("dos_owner", "dos_writer", "dos_reader")})
    assert "s3cret" not in cluster + inner
    assert cluster.count("WHERE NOT EXISTS") == 4
    assert "NOSUPERUSER" in cluster
    assert "REVOKE ALL ON SCHEMA public FROM PUBLIC" in inner
