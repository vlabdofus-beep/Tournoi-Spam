-- =====================================================================
-- V17 : partenaires (panneau de gauche) et Discord / logo des tournois.
-- - Table des partenaires, gérée par les admins, visible par tous.
-- - Lien Discord et logo facultatifs sur chaque tournoi.
-- - Espace de stockage « logos » pour envoyer les images (2 Mo maximum),
--   réservé aux admins et aux organisateurs.
-- À coller UNE fois dans Supabase > SQL Editor > New query > Run.
-- =====================================================================

-- Partenaires
create table if not exists public.partners (
  id          uuid primary key default gen_random_uuid(),
  name        text check (name is null or char_length(name) <= 60),
  logo_url    text check (logo_url is null or logo_url ~ '^https://'),
  discord_url text check (discord_url is null or discord_url ~ '^https://'),
  twitch_url  text check (twitch_url is null or twitch_url ~ '^https://'),
  youtube_url text check (youtube_url is null or youtube_url ~ '^https://'),
  position    int not null default 0,
  created_at  timestamptz not null default now(),
  check (coalesce(name, logo_url, discord_url, twitch_url, youtube_url) is not null)
);
alter table public.partners enable row level security;
drop policy if exists "partenaires lecture" on public.partners;
create policy "partenaires lecture" on public.partners for select to anon, authenticated using (true);
drop policy if exists "partenaires admin" on public.partners;
create policy "partenaires admin" on public.partners for all to authenticated using (public.is_admin()) with check (public.is_admin());
grant select on public.partners to anon, authenticated;
grant insert, update, delete on public.partners to authenticated;

-- Discord et logo des tournois
alter table public.tournaments add column if not exists discord_url text;
alter table public.tournaments add column if not exists logo_url text;
alter table public.tournaments drop constraint if exists tournaments_discord_url_check;
alter table public.tournaments add constraint tournaments_discord_url_check check (discord_url is null or discord_url ~ '^https://');
alter table public.tournaments drop constraint if exists tournaments_logo_url_check;
alter table public.tournaments add constraint tournaments_logo_url_check check (logo_url is null or logo_url ~ '^https://');

-- Stockage des logos (lecture publique, envoi par les admins et organisateurs)
insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
values ('logos', 'logos', true, 2097152, array['image/png', 'image/jpeg', 'image/webp', 'image/gif'])
on conflict (id) do update set public = true, file_size_limit = 2097152,
  allowed_mime_types = array['image/png', 'image/jpeg', 'image/webp', 'image/gif'];

drop policy if exists "logos envoi" on storage.objects;
create policy "logos envoi" on storage.objects for insert to authenticated
  with check (bucket_id = 'logos' and (public.is_admin() or public.is_organizer()));
drop policy if exists "logos suppression" on storage.objects;
create policy "logos suppression" on storage.objects for delete to authenticated
  using (bucket_id = 'logos' and (public.is_admin() or owner = auth.uid()));
