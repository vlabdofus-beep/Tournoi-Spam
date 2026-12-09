-- =====================================================================
-- V16 : nombre maximum de joueurs par tournoi (8, 16 ou 32) et liste d'attente.
-- Les inscrits sont classés par date d'inscription : les N premiers ont
-- une place, les suivants sont en liste d'attente et montent
-- automatiquement quand un inscrit est retiré.
-- À coller UNE fois dans Supabase > SQL Editor > New query > Run.
-- =====================================================================
alter table public.tournaments add column if not exists max_players int;
alter table public.tournaments drop constraint if exists tournaments_max_players_check;
alter table public.tournaments add constraint tournaments_max_players_check check (max_players is null or max_players in (8, 16, 32));

-- Rang d'inscription d'un joueur dans un tournoi (1 = premier inscrit)
create or replace function public.entry_rank(tid uuid, uid uuid)
returns int language sql stable security definer set search_path = public as $$
  select rk from (
    select user_id, row_number() over (order by created_at, user_id)::int as rk
      from public.entries where tournament_id = tid) x
   where x.user_id = uid;
$$;

-- Remplissage de chaque tournoi, lisible par tous (même quand les decks sont masqués),
-- avec le rang du joueur connecté
create or replace function public.tournament_fill()
returns table (tournament_id uuid, total int, my_rank int)
language sql stable security definer set search_path = public as $$
  select e.tournament_id, count(*)::int,
         max(case when e.user_id = auth.uid() then e.rk end)::int
    from (select tournament_id, user_id,
                 row_number() over (partition by tournament_id order by created_at, user_id) as rk
            from public.entries) e
   group by e.tournament_id;
$$;
grant execute on function public.tournament_fill() to anon, authenticated;
revoke execute on function public.entry_rank(uuid, uuid) from public, anon, authenticated;

-- Une salle de draft de tournoi n'accepte que des joueurs qui ont une place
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
    if t.max_players is not null and (public.entry_rank(t.id, new.player_a) > t.max_players
                                      or public.entry_rank(t.id, new.player_b) > t.max_players) then
      raise exception 'Un des deux joueurs est en liste d''attente';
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
