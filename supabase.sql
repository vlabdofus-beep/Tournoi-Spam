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


-- =====================================================================
-- V2 : plusieurs tournois, rôle organisateur, règles par tournoi.
-- À coller UNE fois dans Supabase > SQL Editor > New query > Run.
-- Peut être relancé sans danger.
-- =====================================================================

-- ---------- Rôle organisateur ----------
alter table public.profiles add column if not exists is_organizer boolean not null default false;

create or replace function public.is_organizer()
returns boolean language sql stable security definer set search_path = public as $$
  select coalesce((select (is_organizer or is_admin) and not blocked from public.profiles where id = auth.uid()), false)
$$;
grant execute on function public.is_organizer() to authenticated;

-- ---------- Catalogue des cartes (pour que la base vérifie raretés et bans) ----------
create table if not exists public.cards (
  number  int primary key,
  name    text not null,
  element text not null,
  rarity  text not null
);
insert into public.cards (number, name, element, rarity) values
  (1,'Esprit Feu','fire','common'),
  (2,'Esprit Eau','water','common'),
  (3,'Esprit Nature','nature','common'),
  (4,'Esprit Terre','earth','common'),
  (5,'Esprit Ombre','shadow','common'),
  (6,'Esprit Lumière','light','common'),
  (7,'Hibernatus','water','common'),
  (8,'Croqueur de Fruits Verdoyant','earth','common'),
  (9,'Félin Errant','shadow','common'),
  (10,'Lueur d''Espoir','light','common'),
  (11,'Artisan des Heures','light','common'),
  (12,'Amber','fire','rare'),
  (13,'Blaze','fire','rare'),
  (14,'Hippocampe Nimbé','water','rare'),
  (15,'Princesse Meridia','nature','rare'),
  (16,'Naissance d''Aldrin','nature','rare'),
  (17,'Raffteru','earth','rare'),
  (18,'Maîtresse des Teintes','earth','rare'),
  (19,'Nakyel','shadow','rare'),
  (20,'Éclat du Renard Blanc','shadow','rare'),
  (21,'Léo','light','rare'),
  (22,'Astry','light','rare'),
  (23,'Roi des Flammes Ardentes','fire','epic'),
  (24,'Sylvan, Protecteur de la Verdure','nature','common'),
  (25,'Dragonnet des Lumières','light','epic'),
  (26,'Souverain des Flammes','fire','legendary'),
  (27,'Léviathan des Cieux','water','legendary'),
  (28,'Aldrin & Gorakar','nature','legendary'),
  (29,'Veilleur Nocturne','shadow','legendary'),
  (30,'Sorcière Pyrokinétique','fire','common'),
  (31,'Loutre Intrépide','water','common'),
  (32,'Lisa, la Dragonnière','nature','common'),
  (33,'Le Transporteur Sauvage','earth','common'),
  (34,'Guerrier des Neiges','earth','common'),
  (35,'Protecteur des ruines','earth','common'),
  (36,'Shado, Fléau abyssal','shadow','common'),
  (37,'Maître Thronebéur','light','common'),
  (38,'Logidrake, l''Ignatius','fire','rare'),
  (39,'Scorch, les Lézards Ignés','water','rare'),
  (40,'Soigneuse Astrale des Bois','nature','rare'),
  (41,'Girafe Florale','nature','rare'),
  (42,'Gardien Vert','light','rare'),
  (43,'Luminaire Abyssal','water','epic'),
  (44,'Baleine Farceuse','water','common'),
  (45,'Panthère imaginaire','nature','epic'),
  (46,'Bleu-mange-cailloux','earth','epic'),
  (47,'Régent des Abysses','earth','epic'),
  (48,'Faerylia','shadow','epic'),
  (49,'Ignea','fire','legendary'),
  (50,'Frost & Glacier','water','legendary'),
  (51,'Zayd','earth','legendary'),
  (52,'Mélodie des Divinités','light','legendary'),
  (53,'Pyro','fire','common'),
  (54,'Blancheur Aquatique','water','common'),
  (55,'Neilla','water','common'),
  (56,'Murmures du Corail Noir','water','common'),
  (57,'Lame de la forêt','nature','common'),
  (58,'L''Épine d''Amour','earth','common'),
  (59,'Lums','light','common'),
  (60,'Aidan','fire','common'),
  (61,'Prisonnière de la Machine','fire','common'),
  (62,'Keria','fire','rare'),
  (63,'Fleurmarine','water','common'),
  (64,'Esprit de la Faune','nature','common'),
  (65,'Tisseuse de Mots','nature','common'),
  (66,'Wyrm des Dunes Cornu','earth','common'),
  (67,'Spectre Canin','shadow','common'),
  (68,'Dévoreur de faune','shadow','common'),
  (69,'Wibs l''Enflammé','fire','common'),
  (70,'Souverain des Chutes d''Éther','water','rare'),
  (71,'Cerf des Couleurs Funèbres','nature','rare'),
  (72,'Cornu mythologique','earth','rare'),
  (73,'Souris des blés','earth','rare'),
  (74,'Squall, Émissaire des cauchemars','shadow','rare'),
  (75,'Poulpe Parleur','water','epic'),
  (76,'Sbire des Flammes','fire','common'),
  (77,'Le Héraut des Cendres','fire','common'),
  (78,'L''Inventeur','fire','common'),
  (79,'L''Œil des montagnes','water','common'),
  (80,'Lapin-Plume','nature','common'),
  (81,'Sanglier Doré','earth','common'),
  (82,'Zombie Floral','nature','common'),
  (83,'Rob l''Aventurier','earth','common'),
  (84,'Moxilys, la Fredonneuse','shadow','common'),
  (85,'Épine Médusine','shadow','common'),
  (86,'Dragon Ciel','light','common'),
  (87,'Commando Gerz','earth','rare'),
  (88,'Lames en peine','shadow','rare'),
  (89,'Ameru','light','rare'),
  (90,'Vladislaus','fire','epic'),
  (91,'Gabriel','nature','epic'),
  (92,'Codex des Maux Ancestraux','shadow','epic'),
  (93,'Codex des Sorts Lumineux','light','epic'),
  (94,'Ashtarae Lycaria','shadow','legendary'),
  (95,'Ephial','light','legendary'),
  (96,'Catimimi','fire','common'),
  (97,'Dragosaure Céleste','nature','common'),
  (98,'Catixy','shadow','common'),
  (99,'Crapaud des Étoiles','light','common'),
  (100,'Fleur de Vie','light','common'),
  (101,'Apprenti Évocateur','water','common'),
  (102,'Chouette Polychrome','nature','common'),
  (103,'Maître Amphibian','earth','common'),
  (104,'Aleera Mange-Cauchemars','shadow','common'),
  (105,'Oisillons de Midas','light','common'),
  (106,'Rongeur Nuageux','light','common'),
  (107,'Apprentie de la Mort','fire','rare'),
  (108,'Voyageur des Crêtes','water','rare'),
  (109,'Chimère Brasse-chair','water','rare'),
  (110,'Vivy','shadow','common'),
  (111,'Gazpoison Flottant','shadow','rare'),
  (112,'Shinobi Éclairant','light','rare'),
  (113,'Roi Feu','fire','epic'),
  (114,'Roi Eau','water','epic'),
  (115,'Roi Nature','nature','epic'),
  (116,'Roi Terre','earth','epic'),
  (117,'Roi Ombre','shadow','epic'),
  (118,'Roi Lumière','light','epic'),
  (119,'Verdelune','nature','legendary'),
  (120,'Héraldesse Serpentine','earth','legendary'),
  (121,'Dragon de la Cité Infernale','fire','common'),
  (122,'Le compagnon des esprits','water','common'),
  (123,'Godlur','earth','common'),
  (124,'Yotaru Gardefeuille','nature','common'),
  (125,'Paguroniyx','shadow','common'),
  (126,'Aristocrate Nébulaire','light','common'),
  (127,'Manchot des Laves','fire','common'),
  (128,'Haut-bois des Glaces','water','common'),
  (129,'Koala Fleuri','nature','common'),
  (130,'Sage de la Pierre Sacrée','earth','common'),
  (131,'Bernard, Le Fluide Visqueux','shadow','common'),
  (132,'Glouton des Lueurs','light','common'),
  (133,'Pyropoule','fire','common'),
  (134,'Fleur de Givre','water','common'),
  (135,'Maîtresse de la Girafe Pourpre','nature','common'),
  (136,'Crabe Joyau-Monde','earth','common'),
  (137,'Misty','shadow','common'),
  (138,'Coursier de l''Aube','light','common'),
  (139,'Pyrocoq','fire','rare'),
  (140,'Sarah, Mélodie Marine','water','rare'),
  (141,'Arbre des Mystères','nature','rare'),
  (142,'Guerrier Tatou','earth','rare'),
  (143,'Chef Croac-Croac','shadow','rare'),
  (144,'Zafren','light','rare'),
  (145,'Keria l''ensorcelée','fire','epic'),
  (146,'Serpent de Cristal Arctique','water','epic'),
  (147,'Fanure','nature','epic'),
  (148,'Trésorière','earth','epic'),
  (149,'Kagura','shadow','epic'),
  (150,'Chenille Mielleuse','light','epic'),
  (265,'Aeltheria, Mère Primordiale','divine','divine')
on conflict (number) do update set name = excluded.name, element = excluded.element, rarity = excluded.rarity;

-- ---------- Tournois ----------
create table if not exists public.tournaments (
  id               uuid primary key default gen_random_uuid(),
  name             text not null check (char_length(name) between 3 and 60),
  description      text not null default '' check (char_length(description) <= 500),
  organizer_id     uuid not null references public.profiles(id) on delete cascade,
  deck_count       int  not null default 2 check (deck_count in (1, 2)),
  allow_duplicates boolean not null default false,
  required_card    int  references public.cards(number),
  required_rarity  text check (required_rarity in ('common','rare','epic','legendary','divine')),
  banned_cards     int[] not null default '{}',
  open             boolean not null default true,
  visible          boolean not null default false,
  created_at       timestamptz not null default now()
);

create or replace function public.check_tournament()
returns trigger language plpgsql security definer set search_path = public as $$
declare r text;
begin
  new.banned_cards := coalesce(new.banned_cards, '{}');
  if exists (select 1 from unnest(new.banned_cards) x where x not in (select number from public.cards)) then
    raise exception 'Carte bannie inconnue';
  end if;
  if new.required_card is not null then
    if new.required_card = any(new.banned_cards) then
      raise exception 'La carte imposée ne peut pas être bannie';
    end if;
    if new.required_rarity is not null then
      select rarity into r from public.cards where number = new.required_card;
      if r is distinct from new.required_rarity then
        raise exception 'La carte imposée doit être de la rareté imposée';
      end if;
    end if;
  end if;
  return new;
end $$;
drop trigger if exists tournaments_check on public.tournaments;
create trigger tournaments_check before insert or update on public.tournaments
  for each row execute function public.check_tournament();

-- ---------- Inscriptions aux tournois ----------
create table if not exists public.entries (
  tournament_id uuid not null references public.tournaments(id) on delete cascade,
  user_id       uuid not null references public.profiles(id) on delete cascade,
  deck1         int[] not null,
  deck2         int[],
  created_at    timestamptz not null default now(),
  updated_at    timestamptz not null default now(),
  primary key (tournament_id, user_id)
);

-- Vérifie chaque inscription selon les règles de son tournoi.
create or replace function public.check_entry()
returns trigger language plpgsql security definer set search_path = public as $$
declare t public.tournaments; d int[];
begin
  select * into t from public.tournaments where id = new.tournament_id;
  if not found then raise exception 'Tournoi introuvable'; end if;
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
drop trigger if exists entries_check on public.entries;
create trigger entries_check before insert or update on public.entries
  for each row execute function public.check_entry();

-- ---------- Règles d'accès ----------
alter table public.cards       enable row level security;
alter table public.tournaments enable row level security;
alter table public.entries     enable row level security;

drop policy if exists "cartes lecture" on public.cards;
create policy "cartes lecture" on public.cards for select to anon, authenticated using (true);

drop policy if exists "tournois lecture"     on public.tournaments;
drop policy if exists "tournois creation"    on public.tournaments;
drop policy if exists "tournois modif"       on public.tournaments;
drop policy if exists "tournois suppression" on public.tournaments;
create policy "tournois lecture" on public.tournaments for select to anon, authenticated using (true);
create policy "tournois creation" on public.tournaments for insert to authenticated
  with check (organizer_id = auth.uid() and public.is_organizer());
create policy "tournois modif" on public.tournaments for update to authenticated
  using ((organizer_id = auth.uid() and public.is_organizer()) or public.is_admin())
  with check ((organizer_id = auth.uid() and public.is_organizer()) or public.is_admin());
create policy "tournois suppression" on public.tournaments for delete to authenticated
  using ((organizer_id = auth.uid() and public.is_organizer()) or public.is_admin());

drop policy if exists "entrees lecture"     on public.entries;
drop policy if exists "entrees creation"    on public.entries;
drop policy if exists "entrees modif"       on public.entries;
drop policy if exists "entrees suppression" on public.entries;
create policy "entrees lecture" on public.entries for select to authenticated
  using (user_id = auth.uid() or public.is_admin() or exists (
    select 1 from public.tournaments t where t.id = tournament_id and (t.visible or t.organizer_id = auth.uid())));
create policy "entrees creation" on public.entries for insert to authenticated
  with check (user_id = auth.uid() and public.can_register() and exists (
    select 1 from public.tournaments t where t.id = tournament_id and t.open));
create policy "entrees modif" on public.entries for update to authenticated
  using (user_id = auth.uid())
  with check (user_id = auth.uid() and public.can_register() and exists (
    select 1 from public.tournaments t where t.id = tournament_id and t.open));
create policy "entrees suppression" on public.entries for delete to authenticated
  using (user_id = auth.uid() or public.is_admin() or exists (
    select 1 from public.tournaments t where t.id = tournament_id and t.organizer_id = auth.uid()));

grant select on public.cards to anon, authenticated;
grant select on public.tournaments to anon, authenticated;
grant insert, update, delete on public.tournaments to authenticated;
grant select, insert, update, delete on public.entries to authenticated;

-- Les anciennes tables « registrations » et « settings » (tournoi unique) ne sont plus utilisées.
-- Une fois la V2 vérifiée, tu peux les supprimer :
--   drop table if exists public.registrations; drop table if exists public.settings;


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

-- =====================================================================
-- V5 : date et heure de chaque tournoi.
-- À coller UNE fois dans Supabase > SQL Editor > New query > Run.
-- =====================================================================
alter table public.tournaments add column if not exists starts_at timestamptz;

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

-- =====================================================================
-- V9 : format des matchs du bracket (BO1 ou BO3).
-- À coller UNE fois dans Supabase > SQL Editor > New query > Run.
-- =====================================================================
alter table public.tournaments add column if not exists bracket_format text not null default 'bo1';
alter table public.tournaments drop constraint if exists tournaments_bracket_format_check;
alter table public.tournaments add constraint tournaments_bracket_format_check check (bracket_format in ('bo1', 'bo3'));

-- =====================================================================
-- V10 : résultat partie par partie dans le bracket.
-- Chaque clic sur un joueur lui donne une partie gagnée. En BO1 il gagne
-- le match tout de suite, en BO3 à sa 2e victoire : il passe alors au tour
-- suivant. « Corriger » remet le match à 0-0.
-- Les deux joueurs du match ou l'organisateur peuvent saisir.
-- À coller UNE fois dans Supabase > SQL Editor > New query > Run.
-- =====================================================================

create or replace function public.bracket_game(tid uuid, r int, i int, w uuid, reset boolean default false)
returns jsonb language plpgsql security definer set search_path = public as $$
declare
  br jsonb; m jsonb; nr int; k int; j int; a text; b text; cur jsonb;
  uid uuid := auth.uid(); mgr boolean; need int; sa int; sb int; win text;
begin
  if uid is null or exists (select 1 from public.profiles where id = uid and blocked) then raise exception 'Connexion requise'; end if;
  select bracket, case when bracket_format = 'bo3' then 2 else 1 end into br, need from public.tournaments where id = tid for update;
  if br is null then raise exception 'Le bracket n''est pas encore généré'; end if;
  m := br->'rounds'->r->i;
  if m is null then raise exception 'Match introuvable'; end if;
  if m->>'a' is null or m->>'b' is null then raise exception 'Les deux joueurs de ce match ne sont pas encore connus'; end if;
  select (t.organizer_id = uid or public.is_admin()) into mgr from public.tournaments t where t.id = tid;
  if not coalesce(mgr, false) then
    if uid::text not in (m->>'a', m->>'b') then
      raise exception 'Seuls les joueurs du match et l''organisateur peuvent saisir ce résultat';
    end if;
    if r + 1 < jsonb_array_length(br->'rounds') and (br->'rounds'->(r+1)->(i/2)->>'w') is not null then
      raise exception 'Le match suivant est déjà joué : demande à l''organisateur de corriger';
    end if;
  end if;

  sa := coalesce((m->>'sa')::int, 0); sb := coalesce((m->>'sb')::int, 0); win := m->>'w';
  if reset then
    sa := 0; sb := 0; win := null;
  else
    if win is not null then raise exception 'Ce match est déjà terminé. Utilise « Corriger » pour le reprendre.'; end if;
    if w::text = m->>'a' then sa := sa + 1;
    elsif w::text = m->>'b' then sb := sb + 1;
    else raise exception 'Vainqueur invalide'; end if;
    if sa >= need then win := m->>'a'; elsif sb >= need then win := m->>'b'; end if;
  end if;
  br := jsonb_set(br, array['rounds', r::text, i::text],
        jsonb_build_object('a', m->>'a', 'b', m->>'b', 'w', win, 'sa', sa, 'sb', sb));

  -- propagation : les joueurs des tours suivants suivent les vainqueurs ;
  -- un match dont les joueurs changent repart à 0-0
  nr := jsonb_array_length(br->'rounds');
  for k in 1 .. nr - 1 loop
    for j in 0 .. jsonb_array_length(br->'rounds'->k) - 1 loop
      a := br->'rounds'->(k-1)->(2*j)->>'w';
      b := br->'rounds'->(k-1)->(2*j+1)->>'w';
      cur := br->'rounds'->k->j;
      if (cur->>'a') is distinct from a or (cur->>'b') is distinct from b then
        br := jsonb_set(br, array['rounds', k::text, j::text], jsonb_build_object('a', a, 'b', b, 'w', null, 'sa', 0, 'sb', 0));
      end if;
    end loop;
  end loop;
  update public.tournaments set bracket = br where id = tid;
  return br;
end $$;
grant execute on function public.bracket_game(uuid, int, int, uuid, boolean) to authenticated;

-- =====================================================================
-- V11 : validation des résultats du bracket.
-- Quand un joueur atteint le nombre de victoires du BO (1 en BO1, 2 en BO3),
-- le match attend une validation : un des joueurs du match ou l'organisateur
-- clique sur « Valider le résultat », et le vainqueur passe au tour suivant.
-- À coller UNE fois dans Supabase > SQL Editor > New query > Run.
-- =====================================================================

-- Les joueurs des tours suivants suivent les vainqueurs ; un match dont les
-- joueurs changent repart à 0-0
create or replace function public.bracket_propagate(br jsonb)
returns jsonb language plpgsql immutable as $$
declare nr int := jsonb_array_length(br->'rounds'); k int; j int; a text; b text; cur jsonb;
begin
  for k in 1 .. nr - 1 loop
    for j in 0 .. jsonb_array_length(br->'rounds'->k) - 1 loop
      a := br->'rounds'->(k-1)->(2*j)->>'w';
      b := br->'rounds'->(k-1)->(2*j+1)->>'w';
      cur := br->'rounds'->k->j;
      if (cur->>'a') is distinct from a or (cur->>'b') is distinct from b then
        br := jsonb_set(br, array['rounds', k::text, j::text], jsonb_build_object('a', a, 'b', b, 'w', null, 'sa', 0, 'sb', 0));
      end if;
    end loop;
  end loop;
  return br;
end $$;

-- Contrôle commun : qui peut saisir sur ce match
create or replace function public.bracket_check(tid uuid, r int, i int, out br jsonb, out m jsonb, out need int)
language plpgsql security definer set search_path = public as $$
declare uid uuid := auth.uid(); mgr boolean;
begin
  if uid is null or exists (select 1 from public.profiles where id = uid and blocked) then raise exception 'Connexion requise'; end if;
  select t.bracket, case when t.bracket_format = 'bo3' then 2 else 1 end, (t.organizer_id = uid or public.is_admin())
    into br, need, mgr from public.tournaments t where t.id = tid for update;
  if br is null then raise exception 'Le bracket n''est pas encore généré'; end if;
  m := br->'rounds'->r->i;
  if m is null then raise exception 'Match introuvable'; end if;
  if m->>'a' is null or m->>'b' is null then raise exception 'Les deux joueurs de ce match ne sont pas encore connus'; end if;
  if not coalesce(mgr, false) then
    if uid::text not in (m->>'a', m->>'b') then
      raise exception 'Seuls les joueurs du match et l''organisateur peuvent saisir ce résultat';
    end if;
    if r + 1 < jsonb_array_length(br->'rounds') and (br->'rounds'->(r+1)->(i/2)->>'w') is not null then
      raise exception 'Le match suivant est déjà joué : demande à l''organisateur de corriger';
    end if;
  end if;
end $$;

-- Une partie gagnée, ou remise à 0-0 (reset)
create or replace function public.bracket_game(tid uuid, r int, i int, w uuid, reset boolean default false)
returns jsonb language plpgsql security definer set search_path = public as $$
declare br jsonb; m jsonb; need int; sa int; sb int;
begin
  select * into br, m, need from public.bracket_check(tid, r, i);
  sa := coalesce((m->>'sa')::int, 0); sb := coalesce((m->>'sb')::int, 0);
  if reset then
    sa := 0; sb := 0;
  else
    if m->>'w' is not null then raise exception 'Ce match est déjà validé. Utilise « Corriger » pour le reprendre.'; end if;
    if sa >= need or sb >= need then raise exception 'Le BO est terminé : valide le résultat ou corrige-le.'; end if;
    if w::text = m->>'a' then sa := sa + 1;
    elsif w::text = m->>'b' then sb := sb + 1;
    else raise exception 'Vainqueur invalide'; end if;
  end if;
  br := jsonb_set(br, array['rounds', r::text, i::text],
        jsonb_build_object('a', m->>'a', 'b', m->>'b', 'w', null, 'sa', sa, 'sb', sb));
  br := public.bracket_propagate(br);
  update public.tournaments set bracket = br where id = tid;
  return br;
end $$;

-- Validation du résultat d'un BO terminé : le vainqueur passe au tour suivant
create or replace function public.bracket_validate(tid uuid, r int, i int)
returns jsonb language plpgsql security definer set search_path = public as $$
declare br jsonb; m jsonb; need int; sa int; sb int; win text;
begin
  select * into br, m, need from public.bracket_check(tid, r, i);
  if m->>'w' is not null then raise exception 'Ce résultat est déjà validé'; end if;
  sa := coalesce((m->>'sa')::int, 0); sb := coalesce((m->>'sb')::int, 0);
  if sa >= need then win := m->>'a'; elsif sb >= need then win := m->>'b';
  else raise exception 'Le BO n''est pas terminé'; end if;
  br := jsonb_set(br, array['rounds', r::text, i::text, 'w'], to_jsonb(win));
  br := public.bracket_propagate(br);
  update public.tournaments set bracket = br where id = tid;
  return br;
end $$;

revoke execute on function public.bracket_check(uuid, int, int) from public, anon, authenticated;
grant execute on function public.bracket_game(uuid, int, int, uuid, boolean) to authenticated;
grant execute on function public.bracket_validate(uuid, int, int) to authenticated;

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

-- =====================================================================
-- V13 : code ami (facultatif) sur les comptes.
-- Visible par les joueurs connectés, pas par les visiteurs sans compte.
-- À coller UNE fois dans Supabase > SQL Editor > New query > Run.
-- =====================================================================
alter table public.profiles add column if not exists friend_code text;
alter table public.profiles drop constraint if exists profiles_friend_code_check;
alter table public.profiles add constraint profiles_friend_code_check check (friend_code is null or char_length(friend_code) between 2 and 40);

-- Pseudo Discord et code ami saisis à la création du compte
create or replace function public.handle_new_user()
returns trigger language plpgsql security definer set search_path = public as $$
begin
  insert into public.profiles (id, pseudo, is_admin, discord, friend_code)
  values (
    new.id,
    coalesce(new.raw_user_meta_data->>'pseudo', split_part(new.email, '@', 1)),
    not exists (select 1 from public.profiles where is_admin),
    nullif(left(btrim(coalesce(new.raw_user_meta_data->>'discord', '')), 40), ''),
    nullif(left(btrim(coalesce(new.raw_user_meta_data->>'friend_code', '')), 40), '')
  );
  return new;
end $$;

-- Chacun peut modifier son propre code ami
create or replace function public.set_friend_code(c text)
returns void language plpgsql security definer set search_path = public as $$
declare v text := nullif(btrim(coalesce(c, '')), '');
begin
  if auth.uid() is null then raise exception 'Connexion requise'; end if;
  if v is not null and char_length(v) not between 2 and 40 then raise exception 'Le code ami doit faire de 2 à 40 caractères'; end if;
  update public.profiles set friend_code = v where id = auth.uid();
end $$;
grant execute on function public.set_friend_code(text) to authenticated;

-- =====================================================================
-- V14 : option « Fearless » pour les tournois en draft.
-- Les cartes choisies (pick) par l'un ou l'autre joueur dans les drafts
-- précédents d'un même duel restent bannies pour la suite du BO.
-- À coller UNE fois dans Supabase > SQL Editor > New query > Run.
-- =====================================================================
alter table public.tournaments add column if not exists fearless boolean not null default false;

create or replace function public.card_allowed(r public.matches, card int)
returns boolean language sql stable set search_path = public as $$
  select exists (select 1 from public.cards where number = card)
     and not exists (select 1 from jsonb_array_elements(r.steps) s where (s->>'card')::int = card)
     and (r.tournament_id is null or exists (
          select 1 from public.tournaments t where t.id = r.tournament_id
             and not (card = any(t.banned_cards))
             and (t.required_rarity is null or (select rarity from public.cards where number = card) = t.required_rarity)
             -- fearless : carte déjà choisie dans un draft précédent du même duel
             and not (t.fearless and exists (
                  select 1 from public.matches p, jsonb_array_elements(p.steps) ps
                   where p.tournament_id = r.tournament_id and p.id <> r.id
                     and p.created_at < r.created_at
                     and least(p.player_a, p.player_b) = least(r.player_a, r.player_b)
                     and greatest(p.player_a, p.player_b) = greatest(r.player_a, r.player_b)
                     and ps->>'action' = 'pick' and (ps->>'card')::int = card))));
$$;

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
