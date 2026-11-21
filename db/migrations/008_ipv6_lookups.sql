-- Apply after 007_mail_checks.sql. Safe to paste into the Supabase SQL editor; safe to run twice.
--
-- Indicator lookups gain IPv6 addresses as an indicator type. Existing rows
-- already satisfy the wider constraint.

BEGIN;

ALTER TABLE public.indicator_lookups DROP CONSTRAINT IF EXISTS indicator_lookups_type_check;
ALTER TABLE public.indicator_lookups ADD CONSTRAINT indicator_lookups_type_check
    CHECK (indicator_type IN ('ipv4', 'ipv6', 'domain', 'url', 'md5', 'sha1', 'sha256'));

COMMIT;
