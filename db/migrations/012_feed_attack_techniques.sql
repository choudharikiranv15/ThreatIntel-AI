-- Apply after 011_analyst_feedback.sql. Safe to paste into the Supabase SQL editor; safe to run twice.
--
-- ATT&CK technique IDs a feed article states in its own text, checked against
-- MITRE's published data. Kept so a queued item is posted with them later.
-- The accuracy log gains an 'attack' category: an answer that names a
-- technique no source in the conversation named.

BEGIN;

ALTER TABLE public.feed_items
    ADD COLUMN IF NOT EXISTS attack_techniques text[] NOT NULL DEFAULT '{}';

ALTER TABLE public.feed_items DROP CONSTRAINT IF EXISTS feed_items_attack_techniques_check;
ALTER TABLE public.feed_items ADD CONSTRAINT feed_items_attack_techniques_check
    CHECK (cardinality(attack_techniques) <= 12);

ALTER TABLE public.answer_checks DROP CONSTRAINT IF EXISTS answer_checks_categories_check;
ALTER TABLE public.answer_checks ADD CONSTRAINT answer_checks_categories_check
    CHECK (categories <@ ARRAY['vulnerability', 'indicator', 'email', 'freshness', 'attack']::text[]);

COMMIT;
