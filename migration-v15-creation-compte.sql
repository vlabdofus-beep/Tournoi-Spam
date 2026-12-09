-- =====================================================================
-- V15 : correctif « Database error saving new user » à la création de compte.
-- - Ajoute les colonnes Discord et code ami si une migration a été sautée.
-- - Un pseudo Discord ou un code ami trop court (1 caractère) ou trop long
--   est ignoré au lieu de bloquer la création du compte.
-- Peut être lancé même si les migrations v12 et v13 l'ont déjà été.
-- À coller dans Supabase > SQL Editor > New query > Run.
-- =====================================================================
alter table public.profiles add column if not exists discord text;
alter table public.profiles add column if not exists friend_code text;

create or replace function public.handle_new_user()
returns trigger language plpgsql security definer set search_path = public as $$
declare
  d text := btrim(coalesce(new.raw_user_meta_data->>'discord', ''));
  c text := btrim(coalesce(new.raw_user_meta_data->>'friend_code', ''));
begin
  insert into public.profiles (id, pseudo, is_admin, discord, friend_code)
  values (
    new.id,
    coalesce(new.raw_user_meta_data->>'pseudo', split_part(new.email, '@', 1)),
    not exists (select 1 from public.profiles where is_admin),
    case when char_length(d) between 2 and 40 then d end,
    case when char_length(c) between 2 and 40 then c end
  );
  return new;
end $$;
