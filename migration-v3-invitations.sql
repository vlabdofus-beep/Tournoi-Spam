-- =====================================================================
-- V3 : tournois sur invitation (l'organisateur coche les participants).
-- À coller UNE fois dans Supabase > SQL Editor > New query > Run.
-- =====================================================================
alter table public.tournaments add column if not exists invite_only boolean not null default false;

create table if not exists public.tournament_invites (
  tournament_id uuid not null references public.tournaments(id) on delete cascade,
  user_id       uuid not null references public.profiles(id) on delete cascade,
  primary key (tournament_id, user_id)
);
alter table public.tournament_invites enable row level security;

drop policy if exists "invitations lecture" on public.tournament_invites;
drop policy if exists "invitations gestion" on public.tournament_invites;
create policy "invitations lecture" on public.tournament_invites for select to authenticated
  using (user_id = auth.uid() or public.is_admin() or exists (
    select 1 from public.tournaments t where t.id = tournament_id and t.organizer_id = auth.uid()));
create policy "invitations gestion" on public.tournament_invites for all to authenticated
  using (public.is_admin() or exists (
    select 1 from public.tournaments t where t.id = tournament_id and t.organizer_id = auth.uid() and public.is_organizer()))
  with check (public.is_admin() or exists (
    select 1 from public.tournaments t where t.id = tournament_id and t.organizer_id = auth.uid() and public.is_organizer()));
grant select, insert, delete on public.tournament_invites to authenticated;

-- La vérification des inscriptions refuse désormais les joueurs non invités.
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
  if t.deck_count = 1 then new.deck2 := null;
  elsif new.deck2 is null then raise exception 'Ce tournoi demande deux decks'; end if;
  for i in 1 .. t.deck_count loop
    d := case i when 1 then new.deck1 else new.deck2 end;
    if cardinality(d) <> 4 then raise exception 'Chaque deck doit contenir 4 cartes'; end if;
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
  if t.deck_count = 2 and not t.allow_duplicates and exists (
    select 1 from unnest(new.deck1) x where x = any(new.deck2) and x is distinct from t.required_card) then
    raise exception 'Une carte ne peut pas être dans les deux decks';
  end if;
  new.updated_at := now();
  return new;
end $$;
