-- =====================================================================
-- Tournoi SPAM : base de données Supabase
-- À coller UNE fois dans Supabase > SQL Editor > New query > Run.
-- Le script peut être relancé sans danger (il recrée fonctions et règles).
-- =====================================================================

-- ---------- Tables ----------------------------------------------------

create table if not exists public.profiles (
  id          uuid primary key references auth.users(id) on delete cascade,
  pseudo      text not null,
  is_admin    boolean not null default false,
  blocked     boolean not null default false,
  created_at  timestamptz not null default now()
);
create unique index if not exists profiles_pseudo_unique on public.profiles (lower(pseudo));

-- Nombre de cartes distinctes d'un deck (utilisé dans les contraintes).
create or replace function public.distinct_len(arr int[])
returns int language sql immutable as $$
  select count(distinct x)::int from unnest(arr) as x
$$;

create table if not exists public.registrations (
  user_id     uuid primary key references public.profiles(id) on delete cascade,
  deck1       int[] not null,
  deck2       int[] not null,
  created_at  timestamptz not null default now(),
  updated_at  timestamptz not null default now(),
  constraint deck1_size  check (cardinality(deck1) = 4 and public.distinct_len(deck1) = 4),
  constraint deck2_size  check (cardinality(deck2) = 4 and public.distinct_len(deck2) = 4),
  constraint no_overlap  check (not (deck1 && deck2))   -- aucune carte commune aux deux decks
);

create table if not exists public.settings (
  id       int primary key default 1 check (id = 1),
  open     boolean not null default true,   -- inscriptions ouvertes
  visible  boolean not null default false   -- decks visibles par tous les connectés
);
insert into public.settings (id) values (1) on conflict (id) do nothing;

-- ---------- Fonctions utilitaires ------------------------------------

create or replace function public.is_admin()
returns boolean language sql stable security definer set search_path = public as $$
  select coalesce((select is_admin and not blocked from public.profiles where id = auth.uid()), false)
$$;

create or replace function public.is_blocked()
returns boolean language sql stable security definer set search_path = public as $$
  select coalesce((select blocked from public.profiles where id = auth.uid()), true)
$$;

-- Création automatique du profil à l'inscription.
-- Le tout premier compte créé devient admin.
create or replace function public.handle_new_user()
returns trigger language plpgsql security definer set search_path = public as $$
begin
  insert into public.profiles (id, pseudo, is_admin)
  values (
    new.id,
    coalesce(new.raw_user_meta_data->>'pseudo', split_part(new.email, '@', 1)),
    not exists (select 1 from public.profiles where is_admin)
  );
  return new;
end $$;

drop trigger if exists on_auth_user_created on auth.users;
create trigger on_auth_user_created
  after insert on auth.users
  for each row execute function public.handle_new_user();

-- Date de mise à jour des inscriptions.
create or replace function public.touch_updated_at()
returns trigger language plpgsql as $$
begin new.updated_at := now(); return new; end $$;

drop trigger if exists registrations_touch on public.registrations;
create trigger registrations_touch
  before update on public.registrations
  for each row execute function public.touch_updated_at();

-- Un pseudo est-il libre ? (appelable avant la création du compte)
create or replace function public.pseudo_available(p text)
returns boolean language sql stable security definer set search_path = public as $$
  select not exists (select 1 from public.profiles where lower(pseudo) = lower(p))
$$;

-- ---------- Outils admin (gestion des comptes) -----------------------

create or replace function public.admin_reset_password(target uuid, new_password text)
returns void language plpgsql security definer set search_path = public, extensions as $$
begin
  if not public.is_admin() then raise exception 'Réservé aux admins'; end if;
  if length(new_password) < 6 then raise exception 'Mot de passe trop court (6 caractères minimum)'; end if;
  update auth.users
     set encrypted_password = extensions.crypt(new_password, extensions.gen_salt('bf')),
         updated_at = now()
   where id = target;
end $$;

create or replace function public.admin_delete_user(target uuid)
returns void language plpgsql security definer set search_path = public as $$
begin
  if not public.is_admin() then raise exception 'Réservé aux admins'; end if;
  if target = auth.uid() then raise exception 'Tu ne peux pas supprimer ton propre compte'; end if;
  delete from auth.users where id = target;   -- supprime aussi profil et inscription
end $$;

revoke all on function public.admin_reset_password(uuid, text) from public, anon;
revoke all on function public.admin_delete_user(uuid) from public, anon;
grant execute on function public.admin_reset_password(uuid, text) to authenticated;
grant execute on function public.admin_delete_user(uuid) to authenticated;
grant execute on function public.pseudo_available(text) to anon, authenticated;

-- ---------- Règles d'accès (Row Level Security) ----------------------

alter table public.profiles      enable row level security;
alter table public.registrations enable row level security;
alter table public.settings      enable row level security;

drop policy if exists "profils lisibles"        on public.profiles;
drop policy if exists "profils modif admin"     on public.profiles;
create policy "profils lisibles"    on public.profiles for select to authenticated using (true);
create policy "profils modif admin" on public.profiles for update to authenticated
  using (public.is_admin()) with check (public.is_admin());

drop policy if exists "inscriptions lecture"     on public.registrations;
drop policy if exists "inscriptions creation"    on public.registrations;
drop policy if exists "inscriptions modif"       on public.registrations;
drop policy if exists "inscriptions suppression" on public.registrations;
create policy "inscriptions lecture" on public.registrations for select to authenticated
  using (user_id = auth.uid() or public.is_admin() or (select visible from public.settings where id = 1));
create policy "inscriptions creation" on public.registrations for insert to authenticated
  with check (user_id = auth.uid() and not public.is_blocked() and (select open from public.settings where id = 1));
create policy "inscriptions modif" on public.registrations for update to authenticated
  using (user_id = auth.uid())
  with check (user_id = auth.uid() and not public.is_blocked() and (select open from public.settings where id = 1));
create policy "inscriptions suppression" on public.registrations for delete to authenticated
  using (user_id = auth.uid() or public.is_admin());

drop policy if exists "reglages lecture" on public.settings;
drop policy if exists "reglages admin"   on public.settings;
create policy "reglages lecture" on public.settings for select to anon, authenticated using (true);
create policy "reglages admin"   on public.settings for update to authenticated
  using (public.is_admin()) with check (public.is_admin());

-- ---------- Droits d'accès aux tables (nécessaires sur les nouveaux projets) ----------
grant usage on schema public to anon, authenticated;
grant select                         on public.settings      to anon, authenticated;
grant update                         on public.settings      to authenticated;
grant select, update                 on public.profiles      to authenticated;
grant select, insert, update, delete on public.registrations to authenticated;
grant execute on function public.is_admin()   to authenticated;
grant execute on function public.is_blocked() to authenticated;

-- ---------- Autorisation d'inscription par joueur (gérée dans « Gestion des comptes ») ----------
alter table public.profiles add column if not exists can_register boolean not null default true;

create or replace function public.can_register()
returns boolean language sql stable security definer set search_path = public as $$
  select coalesce((select can_register and not blocked from public.profiles where id = auth.uid()), false)
$$;
grant execute on function public.can_register() to authenticated;

drop policy if exists "inscriptions creation" on public.registrations;
drop policy if exists "inscriptions modif"    on public.registrations;
create policy "inscriptions creation" on public.registrations for insert to authenticated
  with check (user_id = auth.uid() and public.can_register() and (select open from public.settings where id = 1));
create policy "inscriptions modif" on public.registrations for update to authenticated
  using (user_id = auth.uid())
  with check (user_id = auth.uid() and public.can_register() and (select open from public.settings where id = 1));
