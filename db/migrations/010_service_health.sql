-- Apply after 009_answer_checks.sql. Safe to paste into the Supabase SQL editor; safe to run twice.
--
-- Service health: one row per model call and one per answer, with outcome and
-- time only. No requester, conversation, prompt, or message text is stored.
-- Rows older than 90 days are pruned.

BEGIN;

CREATE TABLE IF NOT EXISTS public.service_events (
    id bigserial PRIMARY KEY,
    at timestamp with time zone NOT NULL DEFAULT now(),
    -- model_call: one request to an AI model. answer: one whole reply.
    kind text NOT NULL,
    provider text,
    model text,
    -- model_call: completed or error. answer: answered or failed.
    outcome text NOT NULL,
    -- For a failed model call, the runtime's category, such as rate_limit or timeout.
    error_category text,
    duration_ms integer NOT NULL,
    -- answer only: how many model calls it took, and whether an earlier one failed.
    model_calls integer,
    fallback boolean,

    CONSTRAINT service_events_kind_check CHECK (kind IN ('model_call', 'answer')),
    CONSTRAINT service_events_outcome_check CHECK (outcome IN ('completed', 'error', 'answered', 'failed')),
    CONSTRAINT service_events_duration_check CHECK (duration_ms >= 0),
    CONSTRAINT service_events_text_size CHECK (
        coalesce(length(provider), 0) <= 80 AND coalesce(length(model), 0) <= 120 AND coalesce(length(error_category), 0) <= 60
    )
);

CREATE INDEX IF NOT EXISTS idx_service_events_time ON public.service_events (kind, at DESC);

ALTER TABLE public.service_events ENABLE ROW LEVEL SECURITY;

-- The plugin's least-privilege role (migration 004) gets this table too.
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'threatintel_app') THEN
        GRANT SELECT, INSERT, DELETE ON public.service_events TO threatintel_app;
        GRANT USAGE ON SEQUENCE public.service_events_id_seq TO threatintel_app;
        DROP POLICY IF EXISTS threatintel_app_all ON public.service_events;
        CREATE POLICY threatintel_app_all ON public.service_events
            FOR ALL TO threatintel_app USING (true) WITH CHECK (true);
    END IF;
END
$$;

COMMIT;
