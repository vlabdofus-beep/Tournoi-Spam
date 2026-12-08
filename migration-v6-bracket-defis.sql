-- =====================================================================
-- V6 : bracket à élimination directe (optionnel) et défis de draft libres.
-- À coller UNE fois dans Supabase > SQL Editor > New query > Run.
-- =====================================================================

-- ---------- Bracket ----------
alter table public.tournaments add column if not exists bracket_enabled boolean not null default false;
alter table public.tournaments add column if not exists bracket jsonb;

-- ---------- Défis de draft hors tournoi ----------
alter table public.matches alter column tournament_id drop not null;

create or replace function public.check_match()
returns trigger language plpgsql security definer set search_path = public as $$
declare t public.tournaments;
begin
  if public.is_blocked() then raise exception 'Compte bloqué'; end if;
  if new.tournament_id is null then
    -- défi libre : lancé par l'un des deux joueurs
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
  new.created_by   := auth.uid();
  new.steps        := '[]'::jsonb;
  new.first_player := case when random() < 0.5 then new.player_a else new.player_b end;
  return new;
end $$;

create or replace function public.draft_move(match uuid, card int)
returns void language plpgsql security definer set search_path = public as $$
declare
  r public.matches; t public.tournaments; n int; turn uuid; other uuid;
  acts text[] := array['ban','ban','pick','pick','ban','ban','pick','pick'];
  side int[]  := array[0,1,1,0,0,1,1,0];
begin
  select * into r from public.matches where id = match for update;
  if not found then raise exception 'Salle introuvable'; end if;
  n := jsonb_array_length(r.steps);
  if n >= 8 then raise exception 'Le draft est terminé'; end if;
  other := case when r.first_player = r.player_a then r.player_b else r.player_a end;
  turn  := case when side[n + 1] = 0 then r.first_player else other end;
  if turn is distinct from auth.uid() then raise exception 'Ce n''est pas ton tour'; end if;
  if public.is_blocked() then raise exception 'Compte bloqué'; end if;
  if not exists (select 1 from public.cards where number = card) then raise exception 'Carte inconnue'; end if;
  if r.tournament_id is not null then
    select * into t from public.tournaments where id = r.tournament_id;
    if card = any(t.banned_cards) then raise exception 'Carte bannie dans ce tournoi'; end if;
    if t.required_rarity is not null and (select rarity from public.cards where number = card) <> t.required_rarity then
      raise exception 'Rareté non autorisée dans ce tournoi';
    end if;
  end if;
  if exists (select 1 from jsonb_array_elements(r.steps) s where (s->>'card')::int = card) then
    raise exception 'Carte déjà bannie ou choisie';
  end if;
  update public.matches
     set steps = steps || jsonb_build_array(jsonb_build_object('by', auth.uid(), 'action', acts[n + 1], 'card', card, 'at', now()))
   where id = match;
end $$;

drop policy if exists "matchs suppression" on public.matches;
create policy "matchs suppression" on public.matches for delete to authenticated
  using (public.is_admin()
      or exists (select 1 from public.tournaments t where t.id = tournament_id and t.organizer_id = auth.uid())
      or (jsonb_array_length(steps) = 0 and (created_by = auth.uid()
          or (tournament_id is null and auth.uid() in (player_a, player_b)))));

-- ---------- Saisie des résultats du bracket par les joueurs du match ----------
create or replace function public.report_result(tid uuid, r int, i int, w uuid)
returns jsonb language plpgsql security definer set search_path = public as $$
declare br jsonb; m jsonb; nr int; k int; j int; a text; b text; cur jsonb; uid uuid := auth.uid(); mgr boolean;
begin
  if uid is null or exists (select 1 from public.profiles where id = uid and blocked) then raise exception 'Connexion requise'; end if;
  select bracket into br from public.tournaments where id = tid for update;
  if br is null then raise exception 'Le bracket n''est pas encore généré'; end if;
  m := br->'rounds'->r->i;
  if m is null then raise exception 'Match introuvable'; end if;
  select (t.organizer_id = uid or public.is_admin()) into mgr from public.tournaments t where t.id = tid;
  if m->>'a' is null or m->>'b' is null then raise exception 'Les deux joueurs de ce match ne sont pas encore connus'; end if;
  if not coalesce(mgr, false) then
    if uid::text not in (m->>'a', m->>'b') then
      raise exception 'Seuls les joueurs du match et l''organisateur peuvent saisir ce résultat';
    end if;
    if r + 1 < jsonb_array_length(br->'rounds') and (br->'rounds'->(r+1)->(i/2)->>'w') is not null then
      raise exception 'Le match suivant est déjà joué : demande à l''organisateur de corriger';
    end if;
  end if;
  if w is not null and w::text not in (m->>'a', m->>'b') then raise exception 'Vainqueur invalide'; end if;
  br := jsonb_set(br, array['rounds', r::text, i::text, 'w'], coalesce(to_jsonb(w::text), 'null'::jsonb));
  nr := jsonb_array_length(br->'rounds');
  for k in 1 .. nr - 1 loop
    for j in 0 .. jsonb_array_length(br->'rounds'->k) - 1 loop
      a := br->'rounds'->(k-1)->(2*j)->>'w';
      b := br->'rounds'->(k-1)->(2*j+1)->>'w';
      cur := br->'rounds'->k->j;
      br := jsonb_set(br, array['rounds', k::text, j::text], jsonb_build_object('a', a, 'b', b,
        'w', case when (cur->>'w') is not null and (cur->>'w') in (a, b) then cur->>'w' else null end));
    end loop;
  end loop;
  update public.tournaments set bracket = br where id = tid;
  return br;
end $$;
grant execute on function public.report_result(uuid, int, int, uuid) to authenticated;
