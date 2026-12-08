-- =====================================================================
-- V9 : format des matchs du bracket (BO1 ou BO3).
-- À coller UNE fois dans Supabase > SQL Editor > New query > Run.
-- =====================================================================
alter table public.tournaments add column if not exists bracket_format text not null default 'bo1';
alter table public.tournaments drop constraint if exists tournaments_bracket_format_check;
alter table public.tournaments add constraint tournaments_bracket_format_check check (bracket_format in ('bo1', 'bo3'));
