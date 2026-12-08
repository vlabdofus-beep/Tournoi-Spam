-- =====================================================================
-- V4 : tournois à 0 ou 3 decks, format draft (salles de pick & ban),
--      chat (général, messages privés, salon par tournoi).
-- À coller UNE fois dans Supabase > SQL Editor > New query > Run.
-- Peut être relancé sans danger.
-- =====================================================================

-- ---------- 0 à 3 decks, format draft ----------
alter table public.tournaments drop constraint if exists tournaments_deck_count_check;
alter table public.tournaments add constraint tournaments_deck_count_check check (deck_count between 0 and 3);
alter table public.tournaments add column if not exists format text not null default 'standard';
alter table public.tournaments drop constraint if exists tournaments_format_check;
alter table public.tournaments add constraint tournaments_format_check
  check (format in ('standard', 'draft') and (format <> 'draft' or deck_count = 0));

alter table public.entries alter column deck1 drop not null;
alter table public.entries add column if not exists deck3 int[];

create or replace function public.check_entry()
returns trigger language plpgsql security definer set search_path = public as $$
declare t public.tournaments; d int[];
begin
  select * into t from public.tournaments where id = new.tournament_id;
  if not found then raise exception 'Tournoi introuvable'; end if;
  if t.invite_only and not exists (
    select 1 from public.tournament_invites i where i.tournament_id = t.id and i.user_id = new.user_id) then
    raise exception 'Ce tournoi est sur invitation : tu ne fais pas partie des participants';
  end if;
  if t.deck_count < 3 then new.deck3 := null; end if;
  if t.deck_count < 2 then new.deck2 := null; end if;
  if t.deck_count < 1 then new.deck1 := null; end if;
  for i in 1 .. t.deck_count loop
    d := case i when 1 then new.deck1 when 2 then new.deck2 else new.deck3 end;
    if d is null or cardinality(d) <> 4 then raise exception 'Chaque deck doit contenir 4 cartes'; end if;
    if exists (select 1 from unnest(d) x where x not in (select number from public.cards)) then
      raise exception 'Un deck contient une carte inconnue';
    end if;
    if d && t.banned_cards then raise exception 'Un deck contient une carte bannie'; end if;
    if t.required_rarity is not null and exists (
      select 1 from unnest(d) x join public.cards c on c.number = x where c.rarity <> t.required_rarity) then
      raise exception 'Toutes les cartes doivent être de la rareté imposée';
    end if;
    if t.required_card is not null and not (t.required_card = any(d)) then
      raise exception 'La carte imposée doit être dans chaque deck';
    end if;
    if not t.allow_duplicates and public.distinct_len(d) <> 4 then
      raise exception 'Une même carte ne peut pas apparaître deux fois dans un deck';
    end if;
  end loop;
  if not t.allow_duplicates and t.deck_count >= 2 and (
       exists (select 1 from unnest(new.deck1) x where x = any(new.deck2) and x is distinct from t.required_card)
    or (t.deck_count = 3 and exists (select 1 from unnest(new.deck1) x where x = any(new.deck3) and x is distinct from t.required_card))
    or (t.deck_count = 3 and exists (select 1 from unnest(new.deck2) x where x = any(new.deck3) and x is distinct from t.required_card))) then
    raise exception 'Une carte ne peut pas être dans deux decks';
  end if;
  new.updated_at := now();
  return new;
end $$;

-- ---------- Draft : salles de match ----------
create table if not exists public.matches (
  id            uuid primary key default gen_random_uuid(),
  tournament_id uuid not null references public.tournaments(id) on delete cascade,
  player_a      uuid not null references public.profiles(id) on delete cascade,
  player_b      uuid not null references public.profiles(id) on delete cascade,
  first_player  uuid,
  created_by    uuid references public.profiles(id) on delete set null,
  steps         jsonb not null default '[]'::jsonb,
  created_at    timestamptz not null default now(),
  check (player_a <> player_b)
);

-- Création d'une salle : tournoi en draft, deux joueurs inscrits ; créée par
-- l'organisateur, un admin ou l'un des deux joueurs. Le premier joueur est tiré au sort.
create or replace function public.check_match()
returns trigger language plpgsql security definer set search_path = public as $$
declare t public.tournaments;
begin
  select * into t from public.tournaments where id = new.tournament_id;
  if not found or t.format <> 'draft' then raise exception 'Ce tournoi n''est pas un draft'; end if;
  if (select count(*) from public.entries e where e.tournament_id = t.id and e.user_id in (new.player_a, new.player_b)) <> 2 then
    raise exception 'Les deux joueurs doivent être inscrits au tournoi';
  end if;
  if not (public.is_admin() or (t.organizer_id = auth.uid() and public.is_organizer())
          or (auth.uid() in (new.player_a, new.player_b) and not public.is_blocked())) then
    raise exception 'Seuls l''organisateur ou l''un des deux joueurs peuvent ouvrir cette salle';
  end if;
  new.created_by   := auth.uid();
  new.steps        := '[]'::jsonb;
  new.first_player := case when random() < 0.5 then new.player_a else new.player_b end;
  return new;
end $$;
drop trigger if exists matches_check on public.matches;
create trigger matches_check before insert on public.matches
  for each row execute function public.check_match();

-- Un coup de draft. Ordre en serpent : A, B, B, A, A, B, B, A
-- (ban, ban, pick, pick, ban, ban, pick, pick), A étant le joueur tiré au sort.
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
  select * into t from public.tournaments where id = r.tournament_id;
  if not exists (select 1 from public.cards where number = card) then raise exception 'Carte inconnue'; end if;
  if card = any(t.banned_cards) then raise exception 'Carte bannie dans ce tournoi'; end if;
  if t.required_rarity is not null and (select rarity from public.cards where number = card) <> t.required_rarity then
    raise exception 'Rareté non autorisée dans ce tournoi';
  end if;
  if exists (select 1 from jsonb_array_elements(r.steps) s where (s->>'card')::int = card) then
    raise exception 'Carte déjà bannie ou choisie';
  end if;
  update public.matches
     set steps = steps || jsonb_build_array(jsonb_build_object('by', auth.uid(), 'action', acts[n + 1], 'card', card, 'at', now()))
   where id = match;
end $$;
revoke all on function public.draft_move(uuid, int) from public, anon;
grant execute on function public.draft_move(uuid, int) to authenticated;

alter table public.matches enable row level security;
drop policy if exists "matchs lecture"     on public.matches;
drop policy if exists "matchs creation"    on public.matches;
drop policy if exists "matchs suppression" on public.matches;
create policy "matchs lecture"  on public.matches for select to authenticated using (true);
create policy "matchs creation" on public.matches for insert to authenticated with check (true); -- contrôlé par check_match
create policy "matchs suppression" on public.matches for delete to authenticated
  using (public.is_admin()
      or exists (select 1 from public.tournaments t where t.id = tournament_id and t.organizer_id = auth.uid())
      or (created_by = auth.uid() and jsonb_array_length(steps) = 0));
grant select, insert, delete on public.matches to authenticated;

-- ---------- Chat ----------
-- Salons : « public », « t:<id du tournoi> », « dm:<id joueur 1>:<id joueur 2> » (ids triés).
create table if not exists public.messages (
  id         bigint generated always as identity primary key,
  channel    text not null check (channel ~ '^(public|t:[0-9a-f-]{36}|dm:[0-9a-f-]{36}:[0-9a-f-]{36})$'),
  sender     uuid not null default auth.uid() references public.profiles(id) on delete cascade,
  body       text not null check (char_length(body) between 1 and 1000),
  created_at timestamptz not null default now()
);
create index if not exists messages_channel_time on public.messages (channel, created_at desc);

create or replace function public.can_read_channel(ch text)
returns boolean language sql stable as $$
  select case
    when ch = 'public' then true
    when ch like 't:%' then true
    when ch like 'dm:%' then auth.uid()::text in (split_part(ch, ':', 2), split_part(ch, ':', 3))
    else false end
$$;

alter table public.messages enable row level security;
drop policy if exists "messages lecture"     on public.messages;
drop policy if exists "messages envoi"       on public.messages;
drop policy if exists "messages suppression" on public.messages;
create policy "messages lecture" on public.messages for select to authenticated
  using (public.can_read_channel(channel));
create policy "messages envoi" on public.messages for insert to authenticated
  with check (sender = auth.uid() and not public.is_blocked() and public.can_read_channel(channel)
    and (channel not like 'dm:%' or split_part(channel, ':', 2) < split_part(channel, ':', 3)));
create policy "messages suppression" on public.messages for delete to authenticated
  using (sender = auth.uid() or public.is_admin()
    or (channel like 't:%' and exists (select 1 from public.tournaments t
          where t.id::text = substr(channel, 3) and t.organizer_id = auth.uid())));
grant select, insert, delete on public.messages to authenticated;

-- ---------- Temps réel (chat et salles de draft) ----------
do $$ begin
  if not exists (select 1 from pg_publication_tables where pubname = 'supabase_realtime' and tablename = 'messages') then
    alter publication supabase_realtime add table public.messages;
  end if;
  if not exists (select 1 from pg_publication_tables where pubname = 'supabase_realtime' and tablename = 'matches') then
    alter publication supabase_realtime add table public.matches;
  end if;
end $$;

-- Les inscrits d'un draft (sans deck) sont visibles par tous les connectés,
-- pour pouvoir choisir son adversaire.
drop policy if exists "entrees lecture" on public.entries;
create policy "entrees lecture" on public.entries for select to authenticated
  using (user_id = auth.uid() or public.is_admin() or exists (
    select 1 from public.tournaments t where t.id = tournament_id
      and (t.visible or t.organizer_id = auth.uid() or t.format = 'draft')));
