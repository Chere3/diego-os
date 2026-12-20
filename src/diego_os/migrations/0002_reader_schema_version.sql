-- The reader (API, MCP, backup) can see which migrations are applied. Read only.
GRANT SELECT ON schema_migrations TO dos_reader;
