-- =====================================================================
-- V14 : option « Fearless » pour les tournois en draft.
-- Les cartes choisies (pick) par l'un ou l'autre joueur dans les drafts
-- précédents d'un même duel restent bannies pour la suite du BO.
-- À coller UNE fois dans Supabase > SQL Editor > New query > Run.
-- =====================================================================
alter table public.tournaments add column if not exists fearless boolean not null default false;

create or replace function public.card_allowed(r public.matches, card int)
returns boolean language sql stable set search_path = public as $$
  select exists (select 1 from public.cards where number = card)
     and not exists (select 1 from jsonb_array_elements(r.steps) s where (s->>'card')::int = card)
     and (r.tournament_id is null or exists (
          select 1 from public.tournaments t where t.id = r.tournament_id
             and not (card = any(t.banned_cards))
             and (t.required_rarity is null or (select rarity from public.cards where number = card) = t.required_rarity)
             -- fearless : carte déjà choisie dans un draft précédent du même duel
             and not (t.fearless and exists (
                  select 1 from public.matches p, jsonb_array_elements(p.steps) ps
                   where p.tournament_id = r.tournament_id and p.id <> r.id
                     and p.created_at < r.created_at
                     and least(p.player_a, p.player_b) = least(r.player_a, r.player_b)
                     and greatest(p.player_a, p.player_b) = greatest(r.player_a, r.player_b)
                     and ps->>'action' = 'pick' and (ps->>'card')::int = card))));
$$;
