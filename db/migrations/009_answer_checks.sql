-- Apply after 008_ipv6_lookups.sql. Safe to paste into the Supabase SQL editor; safe to run twice.
--
-- The accuracy log: one row each time an answer is checked against the
-- evidence it was based on. It records the outcome and what was wrong, so the
-- owner can see how often answers needed correcting and why. No requester,
-- conversation, or message text is stored; findings are short sentences that
-- name the conflicting value. Rows older than 180 days are pruned.

BEGIN;

CREATE TABLE IF NOT EXISTS public.answer_checks (
    id bigserial PRIMARY KEY,
    checked_at timestamp with time zone NOT NULL DEFAULT now(),
    -- finalize: before the answer is accepted; delivery: as it is sent.
    stage text NOT NULL,
    outcome text NOT NULL,
    categories text[] NOT NULL DEFAULT '{}',
    findings text[] NOT NULL DEFAULT '{}',

    CONSTRAINT answer_checks_stage_check CHECK (stage IN ('finalize', 'delivery')),
    CONSTRAINT answer_checks_outcome_check CHECK (outcome IN ('clean', 'revision_requested', 'delivered_with_warning')),
    CONSTRAINT answer_checks_categories_check CHECK (categories <@ ARRAY['vulnerability', 'indicator', 'email', 'freshness']::text[]),
    CONSTRAINT answer_checks_findings_size CHECK (cardinality(findings) <= 5)
);

CREATE INDEX IF NOT EXISTS idx_answer_checks_time ON public.answer_checks (checked_at DESC);

ALTER TABLE public.answer_checks ENABLE ROW LEVEL SECURITY;

-- The plugin's least-privilege role (migration 004) gets this table too.
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'threatintel_app') THEN
        GRANT SELECT, INSERT, DELETE ON public.answer_checks TO threatintel_app;
        GRANT USAGE ON SEQUENCE public.answer_checks_id_seq TO threatintel_app;
        DROP POLICY IF EXISTS threatintel_app_all ON public.answer_checks;
        CREATE POLICY threatintel_app_all ON public.answer_checks
            FOR ALL TO threatintel_app USING (true) WITH CHECK (true);
    END IF;
END
$$;

COMMIT;
