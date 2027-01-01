-- Optional least-privilege application role for Aperture Server (not a schema
-- migration). Run after admin-role migrations with a role that can create
-- roles and grant privileges. Set the role password through your secret/vault
-- manager; this script never creates or prints credentials.
--
-- The application role can read/write normal tables and append/read audit
-- records, but cannot UPDATE/DELETE/TRUNCATE audit_log, audit_checkpoints,
-- audit_chain_meta, or audit_anchor_deliveries. Re-run after deployments that
-- add tables so grants cover new tables. Superusers/table owners and OS-level
-- database access can still bypass these grants; pair with external
-- collector/WORM storage for independent detection.

DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aperture_app') THEN
    EXECUTE 'CREATE ROLE aperture_app LOGIN';
  END IF;
END
$$;

ALTER ROLE aperture_app WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
REVOKE CREATE ON SCHEMA public FROM aperture_app;
GRANT USAGE ON SCHEMA public TO aperture_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO aperture_app;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO aperture_app;

REVOKE UPDATE, DELETE, TRUNCATE ON TABLE
  audit_log,
  audit_checkpoints,
  audit_chain_meta,
  audit_anchor_deliveries
FROM aperture_app;

-- Explicit immutable-table grants (SELECT/INSERT only).
GRANT SELECT, INSERT ON TABLE
  audit_log,
  audit_checkpoints,
  audit_chain_meta,
  audit_anchor_deliveries
TO aperture_app;
