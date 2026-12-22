# Veritas — anti-cheat PC check pour serveurs FiveM

Veritas cherche sur un PC Windows les traces laissées par des logiciels de triche, même renommés ou supprimés.
Deux façons de s'en servir :

| Commande | Pour qui | Ce qui se passe |
|---|---|---|
| `veritas scan` | toi, sur ton PC | Scan approfondi (plusieurs minutes), rapport HTML ouvert dans ton navigateur. **Rien n'est envoyé.** `--rapide` : quelques secondes. |
| `veritas check` | un joueur, en screenshare | Le joueur saisit le PIN donné par le staff, le rapport part sur le **panel** du staff. |

![Résultat d'un check dans le panel](docs/screenshots/result.png)

---

## Installation

```powershell
irm https://raw.githubusercontent.com/Mehdiiiii-hub/veritas/main/install.ps1 | iex
```

Le script télécharge la dernière release, **vérifie son empreinte SHA-256**, installe `Veritas.exe` dans
`%LOCALAPPDATA%\Programs\Veritas` et l'ajoute au PATH. Il fait aussi office de mise à jour.

Autres méthodes :

```powershell
scoop bucket add veritas https://github.com/Mehdiiiii-hub/veritas
scoop install veritas

winget install MehdiGuellaf.Veritas      # une fois le manifeste accepté par Microsoft (voir plus bas)
```

Veritas demande les droits administrateur au lancement : c'est nécessaire pour lire la mémoire des services
Windows, le Prefetch et les journaux.

### Commandes

```
veritas                    menu interactif
veritas scan               analyse complète de ce PC
  --out DOSSIER            où enregistrer le rapport (défaut : Documents\Veritas)
  --no-open                ne pas ouvrir le rapport
  --no-update              ne pas chercher de nouvelles règles avant le scan
  --rapide                 scan rapide (quelques secondes) au lieu du scan approfondi
veritas check              check staff : PIN + envoi au panel
  --panel URL  --pin PIN  --save rapport.json
veritas update             télécharge les dernières règles de détection
veritas version
```

`veritas check` a besoin de l'adresse de ton panel : passe `--panel https://ton-panel`, ou publie l'exe avec la variable
de dépôt `VERITAS_PANEL_URL` (lue à la compilation, pas au lancement). Sans l'un des deux, il vise `http://127.0.0.1:8000`.

---

## Check d'un joueur en une ligne

Quand tu génères un PIN, le panel affiche une commande à donner au joueur :

```powershell
irm https://ton-panel/c/AB12CD34 | iex
```

Elle télécharge `Veritas.exe` depuis ton panel (fichier `dist/Veritas.exe`, ou `VERITAS_SCANNER_EXE`), vérifie son SHA-256, puis lance le check en administrateur avec le PIN déjà rempli. Le joueur n'a rien à installer. L'exe est publié « trimmé » (les parties inutilisées de .NET sont retirées) pour être environ deux fois plus léger. Derrière un reverse proxy, fixe `VERITAS_PUBLIC_URL=https://ton-panel`.

## Ce que Veritas analyse

### 1. Signatures (preuve forte)

Elles viennent de la base de règles intégrée (`rules/rules.json`) et, en mode check, du String Builder du panel.

| Source | Ce qui est cherché | Pourquoi ça marche |
|---|---|---|
| Mémoire du service **DPS** | Date de compilation du cheat (`TimeDateStamp` de l'en-tête PE) | DPS enregistre les programmes exécutés avec leur date de compilation |
| Mémoire du service **PcaSvc** | Taille en mémoire du cheat (`SizeOfImage`, hex sur 8 caractères) | PcaSvc garde des infos sur les exécutables lancés |
| Mémoire de n'importe quel processus | N'importe quelle string configurée | Ex. `explorer.exe` garde les noms des fichiers ouverts |
| **SHA-1** des fichiers | Empreinte exacte du cheat | Programmes lancés récemment (BAM), processus actifs, Téléchargements, Bureau, Temp, AppData |

`TimeDateStamp` et `SizeOfImage` viennent de l'en-tête PE : ils survivent au renommage du fichier.

### 2. Programmes lancés, retrouvés dans la mémoire de DPS et PcaSvc

Sans rien connaître du cheat à l'avance, Veritas lit toute la mémoire des services DPS et PcaSvc et liste chaque
programme qui y est enregistré : **chemin complet** (PcaSvc) et **date de compilation** (entrées DPS
`!!nom.exe!AAAA/MM/JJ:HH:MM:SS!`). Ces traces restent après la suppression du fichier, jusqu'au redémarrage du service ou du PC.

Chaque programme retrouvé passe par les mêmes contrôles que l'historique BAM (supprimé, non signé, déguisé, nom suspect).
La date de compilation affichée est directement utilisable comme **DPS String** pour ajouter le cheat à la base.

### 2 bis. Prefetch complet, Amcache et chronologie

- **Prefetch décodé** (format compressé de Windows 10/11) : nombre de lancements, 8 dernières exécutions, chemin complet du programme et fichiers qu'il a chargés. Un programme lancé depuis une clé USB qui n'est plus sur le PC est reconnu par le numéro de série du volume (élevé). Une DLL chargée dans FiveM depuis Temp, Téléchargements, le Bureau ou une clé débranchée est signalée (élevé).
- **Amcache** : Windows garde le chemin et le **SHA-1** des programmes qu'il voit, même supprimés depuis. Les SHA-1 de tes signatures sont comparés à cette liste : un cheat effacé reste détecté.
- **Chronologie** : clés USB, lancements, fichiers créés/renommés/supprimés, installations et alertes sur une seule ligne de temps, pour lire l'histoire (clé branchée → programme lancé → supprimé → cleaner).

### 3. Journal NTFS (USN) : créations, renommages, suppressions

Windows note dans le journal de chaque disque NTFS tous les fichiers créés, renommés et supprimés. Veritas y relit
les 7 derniers jours pour les exécutables (`.exe`, `.dll`, `.sys`, `.jar`, `.bat`, `.ps1`…), avec leur dossier. Un cheat
renommé en `Capcut.exe` garde son **ancien nom** dans le journal, même après suppression.

### 4. Matériel, noyau et bypass

| Source | Ce qui est vérifié |
|---|---|
| Historique **USB** (SetupAPI) | Toutes les clés et disques externes déjà branchés : nom, numéro de série, première fois, dernière connexion, dernier retrait |
| Périphériques **PCI / USB** | Puces des cartes DMA : FPGA Xilinx (`PCI\VEN_10EE`), Altera (`PCI\VEN_1172`), FTDI FT601 (`USB\VID_0403&PID_601F`) |
| **Pilotes kernel** chargés, services pilotes, installations récentes (événement 7045) | Pilotes vulnérables utilisés par kdmapper et les mappers (iqvw64e, gdrv, RTCore64, capcom…), pilotes non signés ou placés dans un dossier utilisateur |
| **Démarrage** | Test signing, contrôle d'intégrité désactivé, débogage noyau, Secure Boot, HVCI, liste de blocage des pilotes vulnérables |
| **Bypass** | DPS / PcaSvc / EventLog redémarrés après le boot, journal NTFS recréé (`fsutil usn deletejournal`), exclusions Windows Defender |

### 5. Scan approfondi (par défaut)

| Ce qui est parcouru | Ce qui est cherché |
|---|---|
| **Tous les fichiers de tous les disques** (sauf le dossier Windows) | En-tête PE de chaque `.exe` / `.dll` / `.sys` comparé aux signatures DPS et PcaSvc : retrouve un cheat **renommé** sur le disque |
| | **Exécutables déguisés** : un programme Windows nommé `.png`, `.txt`, `.pdf`, `.json`… |
| | **Corbeille** : exécutables encore présents, avec leur chemin d'origine et leur date de suppression (fichiers `$I`) |
| | Noms de cheats connus et applis imitées partout sur le disque, SHA-1 si la base en contient |
| **Mémoire de tous les processus** (sauf Windows, antivirus, anti-cheats et le jeu) | Noms de cheats connus, avec leur contexte |
| | **Code injecté** : image PE complète dans de la mémoire privée exécutable, absente de la liste des modules (manual mapping) |

### 6. Comment les cheats FiveM sont chargés et cachés aujourd'hui

| Méthode des tricheurs | Ce que Veritas regarde |
|---|---|
| **Loader livré comme application** (compte + clé de licence, lancé avant FiveM) | Applis installées depuis 14 jours (sans éditeur, dans un dossier utilisateur), applis MSI désinstallées depuis 7 jours, marqueur **KeyAuth** dans la mémoire des processus, domaines de cheats et de loaders dans le **cache DNS** (seuls ceux de la liste sont gardés) |
| **DLL proxy** (`winmm.dll`, `version.dll`… posée à côté du jeu) | DLL au nom d'une DLL Windows et non signée dans les dossiers de FiveM et de GTA V, plugins FiveM non signés, scripts `.asi` |
| **Classe COM + rundll32** (bypass FiveM documenté) | Classes COM de l'utilisateur (`HKCU\Software\Classes\CLSID`) qui pointent vers un fichier supprimé, non signé ou placé dans un dossier utilisateur |
| **Clé USB, téléphone, partage réseau, archive** | Programmes lancés depuis un périphérique qui n'est plus branché, un partage réseau, ou directement depuis une archive WinRAR / 7-Zip / zip |
| **Commandes de nettoyage** (`fsutil usn deletejournal`, `wevtutil cl`, `sc stop dps`…) | Historique PowerShell et Win+R : seules les lignes de contournement sont gardées |
| **Nettoyage de traces** | **UserAssist** (programmes lancés depuis l'explorateur, nombre de lancements), en plus de BAM, Prefetch, DPS, PcaSvc et du journal NTFS |
| **Spoofer / contournement de ban** | Identifiants FiveM / Rockstar (`CitizenFX\kvs`, `ros_id.dat`, `DigitalEntitlements`) recréés récemment |
| **« Bypass avec un OS »** : tricher sur un Windows, montrer un autre Windows propre pendant le check | Autres Windows sur le PC (même sans lettre de lecteur) et leur dernière utilisation, **FiveM utilisé sur un autre Windows**, plusieurs Windows au démarrage, Windows lancé depuis une clé USB / Windows To Go / VHD, FiveM absent ou pas utilisé depuis des jours sur le Windows contrôlé, Windows quasi neuf et presque vide |
| **Cheat EFI renommé** (« boot rename ») : un chargeur .efi qui se lance avant Windows sous le nom « Windows Boot Manager » | Entrées de démarrage UEFI (NVRAM) lues une par une : nom « Windows » mais fichier autre que `bootmgfw.efi` → élevé ; PC qui démarre d'abord sur un chargeur non-Microsoft → élevé ; entrée BCD qui lance autre chose que `winload.efi` → élevé ; `.efi` non signé dans `\EFI\Microsoft` ou `\EFI\Boot` → élevé ; `.efi` inconnu sur la partition EFI → moyen |
| **OS qui bloque les pilotes** (pour empêcher scanners et anti-cheats) | Pilotes refusés par Code Integrity cette semaine (anti-cheat bloqué → élevé), politique WDAC personnalisée (`SiPolicy.p7b`), stratégie qui interdit l'installation de pilotes, Windows modifiés (Atlas, Revi, Ghost Spectre, Tiny11…). Veritas n'a besoin d'**aucun pilote** : si le PC refuse de lancer Veritas lui-même, le staff doit traiter ça comme un check refusé |
| **Remise à zéro** | « Réinitialiser ce PC » récent, Windows.old récent, heure système changée à la main, RAM disk monté ou logiciel de RAM disk installé |

### 7. Heuristiques (sans signature)

Chaque alerte a une gravité. Une alerte est une piste à vérifier, pas une preuve à elle seule.

| Alerte | Gravité |
|---|---|
| Service **DPS**, **PcaSvc**, **EventLog** ou pilote **BAM** arrêté | Élevée |
| Journal **Security** (1102) ou **System** (104) effacé dans les 30 derniers jours | Élevée |
| **DLL non signée chargée dans FiveM**, hors des dossiers de FiveM et du jeu | Élevée |
| **Programme déguisé** : porte le nom d'une appli connue (CapCut, Discord, Steam, svchost…) hors de son dossier d'installation | Élevée |
| Carte DMA possible branchée (FPGA Xilinx/Altera, FTDI FT601) | Élevée (Moyenne si déjà vue mais débranchée) |
| Pilote vulnérable connu chargé, pilote non signé ou placé dans un dossier utilisateur, test signing activé | Élevée |
| DPS ou EventLog redémarré après le démarrage du PC, journal NTFS recréé | Élevée |
| Programme lancé depuis une clé USB qui n'est plus branchée | Élevée |
| Clé USB retirée moins de 2 h avant le scan, Secure Boot coupé, exclusion Defender sur un dossier suspect | Moyenne |
| Exécutable **renommé** pour prendre le nom d'une appli connue, ou dont l'ancien nom est celui d'un cheat (journal NTFS) | Élevée |
| Exécutable renommé ou supprimé de Téléchargements / Bureau / clé USB moins de 2 h avant le scan | Moyenne |
| Nom de cheat connu dans l'historique, sur le disque, dans les processus ou dans la mémoire d'`explorer.exe` | Élevée |
| Exe **non signé** lancé depuis Temp, Téléchargements, le Bureau ou une **clé USB** | Moyenne |
| Programme lancé depuis Téléchargements, le Bureau, Documents ou une clé USB, puis supprimé | Moyenne |
| Outil d'effacement de traces (CCleaner, BleachBit, PrivaZer, Process Hacker…) | Moyenne |
| SysMain arrêté, Prefetch désactivé ou presque vide | Moyenne |
| Windows réinstallé il y a moins de 7 jours, PC redémarré il y a moins de 30 min, machine virtuelle | Moyenne |
| Programme exécuté puis supprimé ailleurs (hors installeurs et mises à jour), corbeille vidée juste avant le scan | Faible |

**Verdict :** `DÉTECTÉ` (signature trouvée) › `SUSPECT` (alerte élevée) › `INCOMPLET` (analyse partielle) › `CLEAN`.
Le panel recalcule toujours le verdict lui-même : un scanner modifié ne peut pas se déclarer clean.

### Base de règles

`rules/rules.json` est embarqué dans l'exe. `veritas scan` vérifie à chaque lancement (5 s maximum)
s'il en existe une version plus récente sur GitHub, et `veritas update` force la mise à jour. Pour ajouter un cheat
à la base, analyse son `.exe` dans le String Builder du panel et recopie ses trois valeurs :

```json
"signatures": [
  { "client": "NomDuCheat", "sha1": "…", "dps": "2024/05/12:14:22:11", "pcasvc": "0001b000" }
]
```

Monte la `version` du fichier (format `AAAA.MM.JJ`) et pousse : tous les Veritas installés la récupèrent.

---

## Le panel (mode check)

Application web FastAPI + JavaScript où le staff gère les signatures, génère les PIN et lit les rapports.

- **String Builder** : dépose le `.exe` ou le `.dll` d'un cheat. Il est **analysé dans le navigateur**, jamais
  envoyé au serveur, et ses SHA-1, DPS String, PcaSvc String et Client Name sont extraits automatiquement.
- **Checks** : PIN de 8 caractères, usage unique, valable 30 minutes.

![String Builder](docs/screenshots/string-builder.png)

```bash
cd panel
python -m venv .venv
.venv\Scripts\activate               # Linux/macOS : source .venv/bin/activate
pip install -r requirements.txt
set VERITAS_ADMIN_PASSWORD=...        # PowerShell : $env:VERITAS_ADMIN_PASSWORD = "..."
python run.py                         # http://127.0.0.1:8000
```

| Variable | Rôle | Défaut |
|---|---|---|
| `VERITAS_ADMIN_PASSWORD` | Mot de passe staff | généré et affiché au démarrage |
| `VERITAS_SECRET_KEY` | Clé de signature des sessions | aléatoire (sessions perdues au redémarrage) |
| `VERITAS_DB` | Fichier SQLite | `veritas.db` |
| `VERITAS_PIN_MINUTES` | Validité d'un PIN | `30` |
| `VERITAS_SECURE_COOKIES` | `1` derrière HTTPS | `0` |

En production : reverse proxy HTTPS (Caddy ou nginx) devant `python run.py --host 127.0.0.1`.

---

## Publier une version

1. Crée le repo `Mehdiiiii-hub/veritas` sur GitHub et pousse le projet.
2. Dans *Settings → Secrets and variables → Actions → Variables*, ajoute `VERITAS_PANEL_URL` (l'adresse HTTPS de ton panel).
3. Publie :
   ```bash
   git tag v2.0.0
   git push origin v2.0.0
   ```
   Le workflow **Release** compile `Veritas.exe`, le publie avec son `.sha256` et met à jour le manifeste Scoop.
   La ligne `irm … | iex` et Scoop marchent dès que le workflow est terminé.
4. **winget** : remplace `InstallerSha256` dans `winget/manifests/…/MehdiGuellaf.Veritas.installer.yaml` par le SHA-256 de la release,
   puis propose les trois fichiers à [microsoft/winget-pkgs](https://github.com/microsoft/winget-pkgs) (ou utilise `wingetcreate submit`).
   La validation par Microsoft prend quelques jours.

> Un exe non signé qui lit la mémoire d'autres processus peut déclencher SmartScreen ou Windows Defender.
> Un certificat de signature de code supprime ces avertissements et facilite l'acceptation sur winget.

Compilation locale sans release : `.\build-scanner.ps1 -PanelUrl https://ton-panel.fr` → `dist\Veritas.exe`.

---

## Architecture

```
veritas/
├── scanner/src/                 Veritas.exe (C# .NET 8, win-x64, un seul fichier)
│   ├── Program.cs               CLI : scan / check / update / menu
│   ├── ScanEngine.cs            Orchestration, verdict
│   ├── MemoryScanner.cs         VirtualQueryEx + ReadProcessMemory par blocs de 4 Mo
│   ├── AhoCorasick.cs           Toutes les strings en une passe (DFA, insensible à la casse, reprise entre blocs)
│   ├── Heuristics.cs            Services, journaux, injection FiveM, exécutions, programmes déguisés, contexte
│   ├── TraceExtractor.cs        Programmes lancés, extraits de la mémoire de DPS et PcaSvc
│   ├── UsnJournal.cs            Journal NTFS : exécutables créés, renommés, supprimés
│   ├── SystemChecks.cs          USB, PCI (DMA), pilotes kernel, démarrage, Defender, redémarrages de services
│   ├── DeepScan.cs              Scan approfondi : tous les fichiers, tous les processus, code injecté
│   ├── ExtraTraces.cs           Loaders, DLL proxy FiveM, COM/rundll32, commandes, UserAssist, DNS, spoofers
│   ├── OsInventory.cs           Autres Windows, disque de démarrage, entrées de démarrage (contre le « bypass OS »)
│   ├── Authenticode.cs          Vérification de signature (WinVerifyTrust)
│   ├── Forensics.cs             BAM, Prefetch, corbeille, infos système, machine virtuelle
│   ├── FileHasher.cs            SHA-1 parallèle des exécutables candidats
│   ├── Rules.cs                 Base de règles intégrée + mise à jour
│   └── HtmlReport.cs            Rapport local
├── rules/rules.json             Base de règles (embarquée dans l'exe, mise à jour depuis GitHub)
├── panel/                       Panel staff (FastAPI, SQLite, JavaScript sans framework)
├── install.ps1                  Installation en une commande
├── bucket/veritas.json          Manifeste Scoop
├── winget/                      Manifestes winget
└── .github/workflows/           Tests + compilation (build.yml), publication (release.yml)
```

**Sécurité du panel :** CSP stricte sans script inline, cookies `HttpOnly` + `SameSite=Strict`, jetons HMAC, limitation des
tentatives de connexion et de PIN. Les données venant du PC analysé sont toujours insérées comme texte, jamais comme HTML.

## Tests

```bash
dotnet run --project scanner/tests                       # scanner : recherche mémoire, DPS/PcaSvc, PE, règles, rapports
python panel/tests/scanner_integration.py "dotnet run --project scanner/tests"   # vrai échange scanner <-> panel
python -m pytest -q panel/tests                          # API : auth, import, PIN, verdicts
python panel/tests/pe_oracle.py *.exe > oracle.json      # valeurs de référence (pefile)
node panel/tests/pe.test.js oracle.json                  # parseur PE JavaScript vs pefile
python panel/tests/ui_e2e.py sample.exe screenshots/     # parcours complet dans Chromium
```

## Limites

- Les traces DPS et PcaSvc disparaissent au redémarrage du PC ou du service ; le rapport signale les redémarrages récents.
- Aucun scan ne voit tout. Un cheat kernel bien caché, une carte DMA dont le firmware imite une vraie carte réseau, ou un
  bootkit dans le firmware sont faits pour être invisibles depuis Windows. Veritas cherche les **traces de leur installation**
  (pilotes, mode test, Secure Boot coupé, identifiants matériels, clés USB) : c'est la limite de ce qu'un outil en mode utilisateur peut prouver.
- Les mots-clés sont cherchés comme mots entiers (« Eulen_loader » oui, « vermeulen » non), mais les mots génériques (« injector », « bypass »…) restent des alertes moyennes à vérifier.
- La base de signatures intégrée est vide au départ ; elle se remplit avec les cheats que tu analyses.
- Le panel ne vérifie pas que le rapport vient bien de Veritas : un joueur avec un PIN valide peut envoyer un rapport
  fabriqué. La vérification de signature côté panel est prévue.

## Cadre légal

`veritas check` affiche ce qui est collecté et ne fait rien sans l'accord du joueur. Annonce les PC checks dans le
règlement du serveur, ne garde les rapports que le temps nécessaire et n'utilise Veritas que sur des PC dont le
propriétaire est d'accord (RGPD).

---

**Mehdi Guellaf** — étudiant en cybersécurité à l'ESILV
