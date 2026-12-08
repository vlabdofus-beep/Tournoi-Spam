-- =====================================================================
-- V7 : accès en lecture pour les visiteurs sans compte.
-- Ils voient les tournois, les inscrits et decks rendus visibles, les salles
-- de draft, le bracket, les statistiques et le salon Général du chat.
-- Il faut toujours un compte pour s'inscrire, défier, écrire.
-- À coller UNE fois dans Supabase > SQL Editor > New query > Run.
-- =====================================================================

-- Pseudos (seule la colonne pseudo est utile aux visiteurs)
drop policy if exists "profils lisibles" on public.profiles;
create policy "profils lisibles" on public.profiles for select to anon, authenticated using (true);
grant select (id, pseudo) on public.profiles to anon;

-- Inscriptions : mêmes règles qu'avant (decks visibles ou tournoi en draft)
drop policy if exists "entrees lecture" on public.entries;
create policy "entrees lecture" on public.entries for select to anon, authenticated
  using ((auth.uid() is not null and (user_id = auth.uid() or public.is_admin())) or exists (
    select 1 from public.tournaments t where t.id = tournament_id
      and (t.visible or t.format = 'draft' or (auth.uid() is not null and t.organizer_id = auth.uid()))));
grant select on public.entries to anon;
grant execute on function public.is_admin() to anon;

-- Salles de draft et défis : lecture seule
drop policy if exists "matchs lecture" on public.matches;
create policy "matchs lecture" on public.matches for select to anon, authenticated using (true);
grant select on public.matches to anon;

-- Chat : les visiteurs lisent seulement le salon Général
drop policy if exists "messages lecture visiteurs" on public.messages;
create policy "messages lecture visiteurs" on public.messages for select to anon using (channel = 'public');
grant select on public.messages to anon;
