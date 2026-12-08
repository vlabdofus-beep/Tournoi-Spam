-- =====================================================================
-- V12 : pseudo Discord (facultatif) sur les comptes.
-- Visible par les joueurs connectés, pas par les visiteurs sans compte.
-- À coller UNE fois dans Supabase > SQL Editor > New query > Run.
-- =====================================================================
alter table public.profiles add column if not exists discord text;
alter table public.profiles drop constraint if exists profiles_discord_check;
alter table public.profiles add constraint profiles_discord_check check (discord is null or char_length(discord) between 2 and 40);

-- Le pseudo Discord saisi à la création du compte est enregistré avec le profil
create or replace function public.handle_new_user()
returns trigger language plpgsql security definer set search_path = public as $$
begin
  insert into public.profiles (id, pseudo, is_admin, discord)
  values (
    new.id,
    coalesce(new.raw_user_meta_data->>'pseudo', split_part(new.email, '@', 1)),
    not exists (select 1 from public.profiles where is_admin),
    nullif(left(btrim(coalesce(new.raw_user_meta_data->>'discord', '')), 40), '')
  );
  return new;
end $$;

-- Chacun peut modifier son propre pseudo Discord
create or replace function public.set_discord(d text)
returns void language plpgsql security definer set search_path = public as $$
declare v text := nullif(btrim(coalesce(d, '')), '');
begin
  if auth.uid() is null then raise exception 'Connexion requise'; end if;
  if v is not null and char_length(v) not between 2 and 40 then raise exception 'Le pseudo Discord doit faire de 2 à 40 caractères'; end if;
  update public.profiles set discord = v where id = auth.uid();
end $$;
grant execute on function public.set_discord(text) to authenticated;
