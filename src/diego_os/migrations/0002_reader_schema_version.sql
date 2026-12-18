-- El lector (API, MCP, respaldo) puede ver qué migraciones están aplicadas. Solo lectura.
GRANT SELECT ON schema_migrations TO dos_reader;
