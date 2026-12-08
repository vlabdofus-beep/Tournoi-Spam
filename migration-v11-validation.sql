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
