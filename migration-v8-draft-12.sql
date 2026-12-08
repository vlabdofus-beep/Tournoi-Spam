-- =====================================================================
-- V8 : nouveau draft.
-- - Un défi (ou une salle de tournoi) doit être accepté par l'adversaire
--   avant de commencer.
-- - 12 étapes, chaque joueur repart avec 4 cartes (un deck SPAM) :
--   A ban, B ban, A pick, B pick, B pick, A pick,
--   B ban, A ban, B pick, A pick, A pick, B pick.
-- - 40 secondes par sélection : passé ce délai, une carte au hasard est
--   jouée à la place du joueur.
-- À coller UNE fois dans Supabase > SQL Editor > New query > Run.
-- =====================================================================

alter table public.matches add column if not exists status text not null default 'active';
alter table public.matches add column if not exists accepted_a boolean not null default true;
alter table public.matches add column if not exists accepted_b boolean not null default true;
alter table public.matches add column if not exists turn_started_at timestamptz;
alter table public.matches drop constraint if exists matches_status_check;
alter table public.matches add constraint matches_status_check check (status in ('pending', 'active', 'declined'));

-- Ordre du draft (1 = joueur tiré au sort pour commencer, 2 = l'autre)
create or replace function public.draft_seq(i int, out act text, out side int)
language sql immutable as $$
  select (array['ban','ban','pick','pick','pick','pick','ban','ban','pick','pick','pick','pick'])[i],
         (array[1,2,1,2,2,1,2,1,2,1,1,2])[i];
$$;

-- Création : le ou les joueurs qui n'ont pas ouvert la salle doivent accepter
create or replace function public.check_match()
returns trigger language plpgsql security definer set search_path = public as $$
declare t public.tournaments;
begin
  if public.is_blocked() then raise exception 'Compte bloqué'; end if;
  if new.tournament_id is null then
    if auth.uid() not in (new.player_a, new.player_b) then
      raise exception 'Tu dois faire partie du défi';
    end if;
  else
    select * into t from public.tournaments where id = new.tournament_id;
    if not found or t.format <> 'draft' then raise exception 'Ce tournoi n''est pas un draft'; end if;
    if (select count(*) from public.entries e where e.tournament_id = t.id and e.user_id in (new.player_a, new.player_b)) <> 2 then
      raise exception 'Les deux joueurs doivent être inscrits au tournoi';
    end if;
    if not (public.is_admin() or (t.organizer_id = auth.uid() and public.is_organizer())
            or auth.uid() in (new.player_a, new.player_b)) then
      raise exception 'Seuls l''organisateur ou l''un des deux joueurs peuvent ouvrir cette salle';
    end if;
  end if;
  new.created_by      := auth.uid();
  new.steps           := '[]'::jsonb;
  new.first_player    := case when random() < 0.5 then new.player_a else new.player_b end;
  new.accepted_a      := auth.uid() = new.player_a;
  new.accepted_b      := auth.uid() = new.player_b;
  new.status          := 'pending';
  new.turn_started_at := null;
  return new;
end $$;

-- Réponse à un défi
create or replace function public.answer_match(match uuid, accept boolean)
returns void language plpgsql security definer set search_path = public as $$
declare r public.matches;
begin
  if public.is_blocked() then raise exception 'Compte bloqué'; end if;
  select * into r from public.matches where id = match for update;
  if not found then raise exception 'Défi introuvable'; end if;
  if auth.uid() not in (r.player_a, r.player_b) then raise exception 'Ce défi ne te concerne pas'; end if;
  if r.status <> 'pending' then raise exception 'Ce défi a déjà reçu une réponse'; end if;
  if not accept then
    update public.matches set status = 'declined' where id = match;
    return;
  end if;
  if auth.uid() = r.player_a then r.accepted_a := true; else r.accepted_b := true; end if;
  update public.matches
     set accepted_a = r.accepted_a, accepted_b = r.accepted_b,
         status = case when r.accepted_a and r.accepted_b then 'active' else 'pending' end,
         turn_started_at = case when r.accepted_a and r.accepted_b then now() else null end
   where id = match;
end $$;

-- Coup commun (choix du joueur ou tirage au sort à l'expiration)
create or replace function public.apply_draft_step(r public.matches, card int, player uuid, auto boolean)
returns void language plpgsql security definer set search_path = public as $$
declare n int := jsonb_array_length(r.steps); s record;
begin
  select * into s from public.draft_seq(n + 1);
  update public.matches
     set steps = steps || jsonb_build_array(jsonb_build_object('by', player, 'action', s.act, 'card', card, 'at', now(), 'auto', auto)),
         turn_started_at = case when n + 1 >= 12 then null else now() end
   where id = r.id;
end $$;

create or replace function public.draft_turn(r public.matches)
returns uuid language sql stable as $$
  select case when (select side from public.draft_seq(jsonb_array_length(r.steps) + 1)) = 1
              then r.first_player
              else case when r.first_player = r.player_a then r.player_b else r.player_a end end;
$$;

create or replace function public.card_allowed(r public.matches, card int)
returns boolean language sql stable set search_path = public as $$
  select exists (select 1 from public.cards where number = card)
     and not exists (select 1 from jsonb_array_elements(r.steps) s where (s->>'card')::int = card)
     and (r.tournament_id is null or exists (
          select 1 from public.tournaments t where t.id = r.tournament_id
             and not (card = any(t.banned_cards))
             and (t.required_rarity is null or (select rarity from public.cards where number = card) = t.required_rarity)));
$$;

create or replace function public.draft_move(match uuid, card int)
returns void language plpgsql security definer set search_path = public as $$
declare r public.matches;
begin
  select * into r from public.matches where id = match for update;
  if not found then raise exception 'Salle introuvable'; end if;
  if r.status <> 'active' then raise exception 'Le draft n''a pas commencé : l''adversaire doit accepter'; end if;
  if jsonb_array_length(r.steps) >= 12 then raise exception 'Le draft est terminé'; end if;
  if public.draft_turn(r) is distinct from auth.uid() then raise exception 'Ce n''est pas ton tour'; end if;
  if public.is_blocked() then raise exception 'Compte bloqué'; end if;
  if not public.card_allowed(r, card) then raise exception 'Carte déjà jouée, bannie ou non autorisée'; end if;
  perform public.apply_draft_step(r, card, auth.uid(), false);
end $$;

-- 40 secondes écoulées : une carte au hasard est jouée pour le joueur
create or replace function public.draft_timeout(match uuid)
returns void language plpgsql security definer set search_path = public as $$
declare r public.matches; c int;
begin
  select * into r from public.matches where id = match for update;
  if not found or r.status <> 'active' or jsonb_array_length(r.steps) >= 12 or r.turn_started_at is null then return; end if;
  if now() < r.turn_started_at + interval '40 seconds' then return; end if;
  select number into c from public.cards x where public.card_allowed(r, x.number) order by random() limit 1;
  if c is null then return; end if;
  perform public.apply_draft_step(r, c, public.draft_turn(r), true);
end $$;

revoke execute on function public.apply_draft_step(public.matches, int, uuid, boolean) from public, anon, authenticated;
grant execute on function public.answer_match(uuid, boolean) to authenticated;
grant execute on function public.draft_move(uuid, int) to authenticated;
grant execute on function public.draft_timeout(uuid) to authenticated;
