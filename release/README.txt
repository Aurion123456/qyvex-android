Qyvex pour LDPlayer (Roblox Android x86_64)
============================================

PREREQUIS (obligatoires, sinon ca crash ou rien ne se passe)
------------------------------------------------------------
1. LDPlayer 14 (Android 14, x86_64), instance 64 bits.
2. Root active dans LDPlayer : Parametres LDPlayer > Autres > Root (activer),
   puis redemarrer l'instance.
3. Roblox version EXACTE 2.750.0.2046 (les offsets du module sont pour cette
   version precise). Une autre version de Roblox = crash ou pas d'injection.
   Desactive les mises a jour auto du Play Store pour Roblox si possible.
4. SELinux en permissif (le mode root de LDPlayer le fait en general).
5. adb accessible (fourni avec LDPlayer, ou decouvert automatiquement).

INSTALLATION (methode APK recommandee)
---------------------------------------
1. Lance ton emulateur LDPlayer, connecte-toi a Roblox une premiere fois
   normalement (verifie que tu es bien en 2.750.0.2046 dans le Play Store).
2. Installe Qyvex.apk sur l'emulateur (glisser-deposer dans LDPlayer, ou
   adb install Qyvex.apk).
3. Ouvre l'app Qyvex depuis l'ecran d'accueil, touche
   "Lancer Qyvex sur Roblox" (accorde le root si demande).
4. Attends ~30 secondes dans Roblox : le menu Qyvex apparait en jeu
   (barre en haut + panneau console).
   Crash au premier lancement = relance l'app 2-3 fois (race connue).

INSTALLATION (methode adb, alternative)
---------------------------------------
1. Double-clique sur install.bat (dans ce dossier).
2. Attends ~30 secondes apres le lancement de Roblox : le menu Qyvex
   apparait en jeu (barre en haut + panneau console).

UTILISATION
-----------
- Onglet </> (haut-centre) : editeur. Colle/tape ton script, bouton Execute.
- Onglet console (>_) : logs des scripts executes + prints du jeu.
- Onglet nuage : scripts de demonstration (dont le loader UNC distant).
- Onglet engrenage : reglages (compteur FPS, horodatages, toast de fin).
- Bouton X (rond bleu pres du logo) : masque l'UI, pastille Qyvex pour rouvrir.
- Les loaders distants marchent : loadstring(game:HttpGet("https://..."))()

DEPANNAGE
---------
- Crash au demarrage (Roblox se ferme tout seul au lancement) :
  relance launch_rbx.sh / install.bat 2-3 fois. C'est une race connue au
  demarrage du moteur, ca finit par passer.
- Aucun menu / pas d'injection : tu as lance Roblox depuis son icone.
  Le chargement de Qyvex passe par le script (wrap LD_PRELOAD consomme a
  chaque lancement). Relance via install.bat.
- Menu present mais Execute ne fait rien : onglet </> d'abord, verifie que
  ton script est bien dans l'editeur, puis Execute (bas a gauche du panneau).
  Les erreurs de script s'affichent dans l'onglet Console.
- Autre version de Roblox installee : desinstalle et reinstalle la
  2.750.0.2046 (APK x86_64), puis relance install.bat.

CONTENU DU PACKAGE
------------------
- libQyvex.so      : le module d'injection (a pousser dans /data/local/tmp/)
- launch_rbx.sh    : lanceur (pose le wrap LD_PRELOAD puis demarre Roblox)
- install.bat      : installateur Windows en un double-clic
- README.txt       : ce fichier
