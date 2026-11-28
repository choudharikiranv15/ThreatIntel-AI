-- Apply after 010_service_health.sql. Safe to paste into the Supabase SQL editor; safe to run twice.
--
-- Analyst feedback: an analyst marks an indicator or a posted feed item as a
-- false positive, or confirms it. Team memory shows only counts and dates;
-- who marked it and why stay internal (the reason is shown to the owner only).
-- One active mark per analyst per target; a mark can be withdrawn.

BEGIN;

CREATE TABLE IF NOT EXISTS public.analyst_feedback (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    about text NOT NULL,
    -- The normalised indicator, or the feed item's key.
    target text NOT NULL,
    verdict text NOT NULL,
    reason text,
    marked_by text NOT NULL,
    created_at timestamp with time zone NOT NULL DEFAULT now(),
    withdrawn_at timestamp with time zone,

    CONSTRAINT analyst_feedback_about_check CHECK (about IN ('indicator', 'feed_post')),
    CONSTRAINT analyst_feedback_verdict_check CHECK (verdict IN ('false_positive', 'confirmed')),
    CONSTRAINT analyst_feedback_size CHECK (length(target) <= 2100 AND coalesce(length(reason), 0) <= 300 AND length(marked_by) <= 120)
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_analyst_feedback_active
    ON public.analyst_feedback (about, target, marked_by) WHERE withdrawn_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_analyst_feedback_target ON public.analyst_feedback (about, target);
CREATE INDEX IF NOT EXISTS idx_analyst_feedback_time ON public.analyst_feedback (created_at DESC);

ALTER TABLE public.analyst_feedback ENABLE ROW LEVEL SECURITY;

-- The plugin's least-privilege role (migration 004) gets this table too.
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'threatintel_app') THEN
        GRANT SELECT, INSERT, UPDATE ON public.analyst_feedback TO threatintel_app;
        DROP POLICY IF EXISTS threatintel_app_all ON public.analyst_feedback;
        CREATE POLICY threatintel_app_all ON public.analyst_feedback
            FOR ALL TO threatintel_app USING (true) WITH CHECK (true);
    END IF;
END
$$;

COMMIT;
