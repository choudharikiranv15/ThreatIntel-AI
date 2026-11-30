-- Apply after 012_feed_attack_techniques.sql. Safe to paste into the Supabase SQL editor; safe to run twice.
--
-- The nightly backup (deploy/gcp/backup-db.sh) runs pg_dump with the plugin's
-- least-privilege role. A dump reads each sequence's current value, which
-- needs SELECT on the sequence; the role had only USAGE (to draw new ids).
-- Reading a counter's value exposes nothing else.

BEGIN;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'threatintel_app') THEN
        GRANT SELECT ON SEQUENCE public.answer_checks_id_seq TO threatintel_app;
        GRANT SELECT ON SEQUENCE public.service_events_id_seq TO threatintel_app;
    END IF;
END
$$;

COMMIT;
