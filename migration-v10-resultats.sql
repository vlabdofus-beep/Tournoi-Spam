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
