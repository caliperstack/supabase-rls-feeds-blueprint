-- Covering indexes for foreign keys in `public` and `internal` schemas
-- (eliminates sequential child-table scans on parent deletes and satisfies Supabase performance lints).

create index if not exists idx_habit_checkins_habit_user
  on public.habit_checkins (habit_id, user_id);

create index if not exists idx_feed_runs_replayed_from
  on internal.feed_runs (replayed_from_run_id)
  where replayed_from_run_id is not null;

create index if not exists idx_feed_raw_archives_partner_id
  on internal.feed_raw_archives (partner_id);

create index if not exists idx_feed_quarantine_run_id
  on internal.feed_quarantine (run_id);

create index if not exists idx_feed_quarantine_partner_id
  on internal.feed_quarantine (partner_id);
