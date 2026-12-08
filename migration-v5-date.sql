-- =====================================================================
-- V5 : date et heure de chaque tournoi.
-- À coller UNE fois dans Supabase > SQL Editor > New query > Run.
-- =====================================================================
alter table public.tournaments add column if not exists starts_at timestamptz;
