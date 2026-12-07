# Tournois SPAM — inscriptions

Page d'inscription au tournoi du jeu de cartes SPAM : création de compte (pseudo + mot de passe, sans e-mail), inscription de deux decks de 4 cartes sans carte commune, et administration (visibilité des decks, ouverture des inscriptions, gestion des comptes).

- `index.html` : le site (hébergé par GitHub Pages).
- `supabase.sql` : la base de données et ses règles de sécurité (Supabase).

## Mise en route (une seule fois)

1. **Créer la base** : Supabase > *SQL Editor* > *New query*, coller tout `supabase.sql`, cliquer *Run*.
2. **Désactiver la confirmation par e-mail** (indispensable, les comptes n'ont pas d'e-mail) :
   Supabase > *Authentication* > *Sign In / Providers* > *Email* > décocher **Confirm email** > *Save*.
3. **Mettre en ligne**, au choix :
   - **Cloudflare Workers** (comme les autres sites) : Cloudflare > *Workers & Pages* > *Create* > *Import a repository* > `Tournoi-spam`, sans commande de build (le fichier `wrangler.jsonc` suffit). Chaque push sur `main` redéploie.
   - **GitHub Pages** : dépôt > *Settings* > *Pages* > *Deploy from a branch*, `main`, `/ (root)`.
4. **Créer ton compte en premier** sur le site : le tout premier compte créé devient automatiquement admin.

## Fonctionnement

- Les mots de passe sont gérés par Supabase Auth (chiffrés, jamais lisibles). En interne, chaque pseudo est associé à une adresse technique `pseudo@joueurs.tournoi-spam.fr` qui ne reçoit jamais de mail.
- Les règles sont appliquées par le serveur : un joueur ne peut modifier que sa propre inscription, uniquement si les inscriptions sont ouvertes et que son compte n'est pas bloqué ; les decks des autres ne sont lisibles que par les admins, ou par tous quand l'admin les rend visibles. La base refuse aussi un deck qui n'a pas 4 cartes distinctes ou une carte présente dans les deux decks.
- Gestion des comptes (admin) : autoriser ou non un joueur à s'inscrire (interrupteur, autorisé par défaut), rendre ou retirer admin, bloquer, réinitialiser un mot de passe, supprimer un compte (supprime aussi son inscription).
- Pour changer la taille des decks : `DECK_SIZE` dans `index.html` et les contraintes `deck1_size` / `deck2_size` dans `supabase.sql`.

## V2 : plusieurs tournois

- Coller `migration-v2-tournois.sql` dans le SQL Editor de Supabase (une fois).
- Un admin donne le rôle **Organisateur** dans Administration > Gestion des comptes.
- Un organisateur crée ses tournois dans l'onglet **Organiser** : 1 ou 2 decks, doublons autorisés ou non, carte imposée, rareté imposée, cartes bannies ; il ouvre ou ferme les inscriptions et rend les decks visibles, tournoi par tournoi.
- La base vérifie chaque inscription selon les règles de son tournoi (table `cards` pour les raretés et les bans).
- La carte imposée est placée dans chaque deck ; elle est la seule carte autorisée dans les deux decks quand les doublons sont interdits.
