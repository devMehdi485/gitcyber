# STATUS.md — État actuel du projet GitCyber (Document de passation)

**Date du relevé :** 2026-12-15  
**Statut :** **Prototype MVP figé** (développement mis en pause pour audit sécurité, durcissement d'isolation et refonte/renforcement des tests).  
**Environnement vérifié :** Windows (PowerShell 5.1), Python `3.14.6`, FastAPI + Uvicorn + pytest `9.2.0`. Mises à jour du 2026-12-15 (sandbox Docker, puis durcissement de la sandbox) vérifiées sous Python `3.13.1`, pytest `9.1.1`, Docker Desktop `29.10.1` (moteur Linux, VM 4 CPU).

Ce document décrit **factuellement** où en est le code aujourd'hui, ce qui a été vérifié, et surtout **quelles sont les failles de sécurité, limites architecturales et insuffisances des tests actuels** pour permettre à un autre développeur ou agent IA de reprendre sainement.

---

## 1. Inventaire exact de ce qui est implémenté aujourd'hui

### Backend (`backend/`)
- **Serveur & API (`backend/main.py`, `backend/security.py`)** : FastAPI fonctionnel avec routes `/api/health`, `/api/demos`, `/api/scan`, `/api/scan/stream` (SSE), `/api/badge/{owner}/{repo}.svg`, `/docs`, `/` et catch-all `/{owner}/{repo}`. Admission des scans (`ScanGate` : 3 actifs + 12 en attente au total, 1 simultané et 12 par 10 min par client, place liée à la tâche et non à la requête), CORS fermé par défaut, CSP et en-têtes de sécurité, messages d'erreur génériques.
- **Persistance / Cache (`backend/pipeline.py`)** : aucun stockage disque/BDD. `SCAN_CACHE` est un cache en mémoire borné (256 entrées, LRU), réinitialisé à chaque redémarrage du serveur.
- **Ingestion (`backend/github_ingestor.py`, `backend/demo_repos.py`)** :
  - 4 dépôts virtuels intégrés (`demo/trojan-base64-exfil`, `demo/agent-skill-hijack`, `demo/supply-chain-backdoor`, `demo/clean-fastapi-starter`) avec cibles réseau factices RFC 5737 (`198.51.100.x`) et `.invalid`.
  - Ingestion GitHub via `api.github.com` + `raw.githubusercontent.com` : noms validés avant toute URL, dépôts privés refusés par défaut (`GITCYBER_ALLOW_PRIVATE_REPOS`), branche épinglée sur un SHA de commit, chemins dangereux écartés, `150 Ko`/fichier et `6 Mo` au total imposés sur les octets reçus, `max_files=80` (max `200`), réponses inattendues converties en erreurs propres. `ScanReport.coverage` mesure la part du dépôt lue ; un scan partiel est signalé (résumé, interface, badge).
- **Couche 1 — Analyse statique (`backend/analyzers/static_ast.py`)** :
  - Python : `ast.NodeVisitor` détectant appels système/réseau/désérialisation, résolvant des concaténations simples et `chr()`, décodant Base64/Hex/ROT13 et ré-analysant le code Python décodé.
  - JS/TS : arbre syntaxique Tree-sitter (`backend/analyzers/js_ast.py`), repli sur les expressions régulières si Tree-sitter manque.
  - `package.json`, Shell, `Makefile`, `Dockerfile`, `.github/workflows/*.yml` : détection par expressions régulières ligne par ligne et parsing JSON des `scripts` npm.
- **Couche 1B — Dépendances (`backend/analyzers/dependency_audit.py`)** :
  - Parse `requirements*.txt`, `pyproject.toml`, `package.json`.
  - Détecte URLs `http://` / `git+http://` et typosquatting par distance de Damerau-Levenshtein `<= 1` sur deux `set` codés en dur (`TOP_PYPI_PACKAGES`, `TOP_NPM_PACKAGES`).
  - Option `enable_live_registry` vérifiant uniquement si PyPI/npm répond HTTP `200` ou `404`.
- **Couche 3 — Audit sémantique (`backend/analyzers/semantic_agent.py`)** :
  - Règles regex/JSON sur `SKILL.md`, `AGENTS.md`, `CLAUDE.md`, `README.md`, `.cursorrules`, `mcp.json`, `.mcp.json`, `.claude/settings.json`.
  - Détecteur déterministe, sur tous les fichiers, des textes adressés aux auditeurs IA pour influencer l'audit (`find_auditor_manipulation`).
- **Couche 5 — Revue IA (`backend/analyzers/ai_reviewer.py`, `backend/llm_client.py`)** : agent LLM (OpenAI ou compatible, Gemini) à outils en lecture seule (`read_file`, `search` littéral, `decode`), contenu du dépôt encadré par un nonce, alertes retenues seulement si l'extrait cité est vérifié dans le fichier, ajout seulement, pénalité plafonnée à 30, jusqu'à 3 cibles de détonation supplémentaires, confirmation par la sandbox, résumé de la chaîne d'attaque. Bornes : 6 tours, 16 appels d'outil, 300 000 caractères, 90 s. OpenRouter pris en charge (`OPENROUTER_API_KEY`, `OPENROUTER_MODEL`). **Essai réel** (voir §2.B).
- **Couche 2 — Canary Sandbox (`backend/sandbox/`)** :
  - `canary.py` génère des jetons canaris jetables (`.env`, `.ssh/id_rsa`, `.aws/credentials`) sans toucher au disque (`generate_canary_material`), ou les écrit dans un dossier temporaire pour le mode local.
  - `docker_backend.py` construit l'image de sandbox depuis `python:3.12-slim` **épinglé par digest** (+ `strace`, `nodejs`, `make`, `curl`, `netcat`, stdlib précompilée, comptes `dev0`…`dev7`), la préchauffe au démarrage, et lance un conteneur jetable par scan : `--init`, `--network none`, `--dns 127.0.0.1`, `--read-only`, `--cap-drop ALL` + `SETUID`/`SETGID`/`KILL`, `no-new-privileges`, `--ipc none`, `--pids-limit 128`, `--memory 512m`, `--cpus 2`, tmpfs `noexec`, aucun montage hôte. Entrée par `stdin`, sortie sur `stdout` encadrée par un nonce.
  - Un orchestrateur root dans le conteneur lance chaque cible sous son propre uid (`1000 + i`, sans capability) via `setpriv`, sous `strace -f` écrivant dans un FIFO réservé à root. `kernel_trace.TraceParser` analyse ce flux dans le conteneur (exec, connect, noms DNS, canaris, accès aux preuves/hooks, écritures hors espace de travail), avec un quota par type d'événement et un compteur de ce qui est écarté. Les hooks Python envoient leurs événements sur un pipe hérité, vidé en continu par l'orchestrateur.
  - 4 cibles en parallèle ; si les compteurs cgroup montrent une saturation PID/mémoire, tout est rejoué cible par cible (et la saturation est attribuée au fichier fautif) ; une cible en dépassement de délai est rejouée seule.
  - `kernel_trace.merge_with_hooks` marque `evasion=True` toute action vue par le noyau mais pas par les hooks d'une cible Python instrumentée.
  - `detonator.py` construit le plan (au plus 8 cibles : Python, scripts npm d'installation, `Makefile`, shell, JavaScript), choisit le backend (`resolve_backend`, `GITCYBER_SANDBOX` = `auto`/`docker`/`local`, `timeout=4.0s` par cible) et corrèle les événements en findings. En `auto` sans Docker, seuls les dépôts démo sont exécutés (hooks locaux, Python seulement) ; un dépôt GitHub réel n'est pas exécuté.
  - Le runner relance une cible avec des modules factices si une dépendance tierce manque (Node : préchargement qui remplace les modules absents), pour que la charge placée après les `import` s'exécute.
  - `sitecustomize_template.py` monkey-patche `builtins.open`, `io.open`, `socket.*`, `urllib.request.urlopen`, `http.client`, `subprocess.Popen`, `os.system`, `os.popen`, `os.remove`, `os.unlink`, `shutil.rmtree`, et installe un audit hook PEP 578 (non désinstallable) couvrant `os.open`, `_socket`, `os.exec*`, `posix_spawn`, `ctypes` et l'introspection `gc`.
- **Visualisation & Score (`backend/graph_builder.py`, `backend/scoring.py`)** :
  - Génère le diagramme Mermaid `flowchart LR` et calcule un score `0–100` par pénalités plafonnées.

### Frontend (`frontend/`)
- Interface monopage (`index.html`, `styles.css`, `app.js`) avec bilinguisme FR/EN, streaming SSE, rendu Mermaid.js (via CDN), jauge de score, 6 onglets de preuves et inspecteur de code.
- **Aucune suite de tests automatisés ne couvre le frontend** (vérifié uniquement par `GET /` retournant 200 HTML et chargement manuel/smoke test HTTP).

---

## 2. Vérifications réellement exécutées à ce stade

### A. Suite `pytest` (`python -m pytest -v`)
**Résultat observé après la dernière modification :** `459 passed in 157.41s` (Python 3.13.1, Windows, Docker disponible ; la durée varie de 60 à 210 s selon la charge de Docker Desktop). Sans Docker (client absent du `PATH`) : `421 passed, 38 skipped`.

| Fichier de test | Nb de tests | Ce qui est testé |
|---|---:|---|
| `tests/test_api.py` | 3 | `GET /api/health`, `GET /api/demos`, `POST /api/scan` sur les 4 démos, stream SSE sur 1 démo, badge SVG, HTML `/` et `/demo/trojan-base64-exfil` via `TestClient`. |
| `tests/test_api_security.py` | 11 | Limites par client et globales (`429`/`503`, `Retry-After`), fenêtre de débit, **déconnexion qui ne libère pas la place** tant que le scan tourne, refus aussi sur le flux SSE, entrées invalides (`422`/`400`), erreurs internes non divulguées, CORS fermé, CSP sans `unsafe-inline` pour les scripts, CSP des badges, cache borné, scan partiel signalé (résumé, `coverage`, badge), page limitée aux scripts figés avec SRI. |
| `tests/test_github_ingestor.py` | 29 | API GitHub simulée (`httpx.MockTransport`) : identifiants piégés (`..`, `?`, `#`, `%2F`, hôte voisin) refusés avant toute URL ; dépôt privé ou de visibilité inconnue refusé ; lecture au SHA épinglé, `#` encodé ; chemins `../`, absolus, `\`, `//`, contrôle écartés et comptés ; taille imposée sur les octets reçus, fichiers binaires rejetés ; arbre tronqué et limite `max_files` reportés ; JSON illisible ou inattendu, SHA forgé, branche par défaut piégée, `full_name` invalide, `403` de quota, `429`, `404`, `422`, `500` → erreurs propres. |
| `tests/test_dependency_audit.py` | 1 | Détection de 4 typosquats synthétiques (`reqeusts`, `colourama`, `numppy`, `axois`) et 1 URL `git+http://` (`enable_live_registry=False`). |
| `tests/test_false_positives.py` | 6 | Non-régression sur 5 extraits synthétiques inspirés des faux positifs trouvés sur les repos trending (Figma `.env`, badge `shields.io` + `.claude/settings.json`, `process.env` JS + commentaire `eval` + `sha256sum`, `numba`/`httpx2`/`qs`/`cypress`, `os.getenv("OPENAI_API_KEY")` + `platform.win32_ver()`, ce dernier détoné sur les backends `local` et `docker`). |
| `tests/test_graph_and_scoring.py` | 2 | Sanitization de caractères spéciaux Mermaid dans un cas unitaire, calcul de score propre vs menace, rendu SVG badge. |
| `tests/test_kernel_trace.py` | 6 | Décodage des chaînes `strace` et des requêtes DNS, identification des canaris, extraction d'événements, recollage des appels entrelacés `<unfinished ...>`/`resumed`, quota par type face à une inondation, marquage `evasion` seulement pour une cible Python instrumentée. |
| `tests/test_sandbox_detonator.py` | 29 | **Démos** sur `local` et `docker` (trojan, hijack, dépôt sain, dépendance manquante) ; `postinstall` npm et `Makefile` tracés jusqu'au `curl` et au nom DNS ; cible Node (lecture `id_rsa`, DNS) et `install.sh` (lecture `.aws/credentials`, `nc`). **Local** : lecture hôte bloquée, contournement `os.open` vu par l'audit hook avec `fichier:ligne`. **Isolation Docker sans hooks** (`instrument=False`) : `_socket.connect` → `ENETUNREACH` + `NET_CONNECT` noyau ; uid `1000`, `CapEff=0`, `NoNewPrivs=1`, compte réel ; écritures `/usr`, `/etc`, `/root` refusées et tracées ; preuves hors d'atteinte (`/sandbox/private`, `/proc/1/fd/1`, `kill(1)`, réécriture des hooks) ; fork bomb plafonnée et attribuée ; 900 Mo tués sans arrêter le scan ; boucle infinie interrompue ; trace seule (canari via `os.open`, DNS, exec). **Inondation + disque plein** : tmpfs rempli puis 20 400 actions de bruit, canari et DNS toujours rapportés, « Kernel Trace Flooded ». **Famine** : fork bomb ou CPU saturé dans une cible n'empêchent pas la charge d'une autre (rejeu seul), pas de rejeu sur un scan sain, uid distinct par cible. **Avec hooks** : `_socket` attribué sans fausse évasion, neutralisation des globals du hook sans effet, `gc.get_objects` bloqué, `_posixsubprocess.fork_exec` (non audité) détecté comme évasion. Politique : dépôt non fiable sans Docker → non exécuté. |
| `tests/test_semantic_agent.py` | 2 | Détection sur 3 fichiers synthétiques (`SKILL.md`, `AGENTS.md`, `mcp.json`) et 0 alerte sur 2 docs saines. |
| `tests/test_ai_reviewer.py` | 67 | Modèle simulé et supposé manipulé : décodage base64+zlib puis alerte retenue avec ligne calculée par GitCyber ; affirmations invérifiables rejetées (fichier inconnu, extrait absent ou trop court, sévérité invalide, charge non décodée par l'outil) ; plafonds d'alertes et de détonations ; aucune alerte retirée ni score amélioré, y compris via le pipeline complet ; pénalité plafonnée à 30 ; faux marqueur de fin de données resté dans l'enveloppe ; manipulation détectée même si le modèle se tait (4 cas positifs, 4 textes ordinaires ignorés) ; outils confinés au snapshot (`../`, chemins absolus, regex, outil inconnu, bombe zlib, ReDoS) ; 9 décodages ; budget de tours, d'outils et de caractères ; erreurs du fournisseur, JSON invalide, exception, délai → scan inchangé ; clients OpenAI/OpenRouter/Gemini (mode JSON, pas d'outils, clé Gemini hors de l'URL, erreurs sans clé, réessais sur `429`/`503` mais pas sur `401`, budget de sortie épuisé expliqué) ; extraits vérifiés morceau par morceau (numéros de ligne recopiés, lignes non contiguës, « … », lignes coupées) et rejetés si un seul morceau est inventé ; texte décodé accepté comme preuve seulement s'il vient du fichier nommé ; menace déjà connue non pénalisée deux fois ; modèle lent amené à conclure avant l'échéance ; réponses JSON entourées de texte ou de `<think>` ; **Docker** : un fichier JS non signalé, exécuté seulement à la demande de l'agent, lit le `.env` canari et l'alerte IA est confirmée par la sandbox. **Audit complémentaire des fichiers d'agents** : ajoute ses alertes à côté de celles de l'agent (injection en français), ne peut pas demander de détonation, est vérifié de la même façon, une menace vue par les deux passes comptée une fois, l'échec d'une passe n'annule pas l'autre. |
| `tests/test_adversarial.py` | 34 | Corpus `tests/adversarial_corpus.py` (9 dépôts piégés pour échapper aux règles, 3 dépôts sains mais suspects). **Fuzz d'un modèle hostile** : 25 réponses aléatoires par dépôt (extraits réels ou inventés, chemins étrangers, champs `score`/`verdict`/`remove_findings` injectés, JSON cassé, erreurs `503`), aucune alerte retirée, score jamais meilleur, pénalité ≤ 30, chemins et détonations confinés au dépôt (61 alertes acceptées, 2 185 rejetées, 35 scans pénalisés sur 275) ; même propriété à travers le pipeline. Une alerte IA plus grave que la règle au même endroit compte (escalade), à gravité égale non. Note aux auditeurs IA en français détectée sans l'IA (3 positifs, 3 textes ordinaires ignorés). **Docker** : chaque dépôt du corpus dans le pipeline complet (8 charges trouvées sans l'IA, 3 dépôts sains `SAFE`), charge `/dev/tcp` exécutée sous `bash`, et la charge que seule l'IA voit (module, méthode et chemin décodés par une fonction maison en JS) détonée à sa demande et prouvée. |
| `tests/test_js_ast.py` | 50 | Arbre syntaxique JS/TS : 17 techniques d'évasion (dont au moins 8 invisibles à l'ancien analyseur par motifs) — `require` et méthodes calculés, `eval` via `globalThis`/indirect/alias/`vm`, `[].constructor.constructor`, chemins en codes de caractères, appel sur plusieurs lignes, gabarits, chaînes inversées, échappements hex, environnement envoyé sur le réseau, `process.binding`, déstructuration renommée, décodeur XOR dans `.map`, charges base64/hex décodées et réanalysées ; TypeScript, `import x = require()`, TSX. 17 extraits de code ordinaire sans alerte (dont 3 faux positifs trouvés sur de vrais paquets npm : code minifié réutilisant un nom court, nom de module dans une constante, paramètre qui masque un module). Sources hostiles (concaténation de 20 000 termes, 3 000 parenthèses, `repeat(1e9)`, tableau de 50 000 éléments, octets invalides) traitées en moins de 10 s ; 6 couches `eval(atob(..))` bornées ; repli sur l'ancien analyseur sans Tree-sitter ; imports locaux en arêtes du graphe. |
| `tests/test_py_ast.py` | 98 | Arbre syntaxique Python avec pliage des valeurs. **50 techniques d'évasion** : `getattr` et `__import__` sur des noms assemblés (concaténation, f-string, `.format()`, `%`, `[::-1]`, `''.join`), `__builtins__.__dict__`, `globals()['__builtins__']`, `__getattribute__`, `sys.modules`, `vars(os)`, `importlib` calculé, alias par affectation, `import os.path` ; chemins de secrets calculés (`os.path.join`, `Path.home() / …`, codes de caractères) ; charges Base64+zlib, hex+XOR, XOR par `lambda` ou `itertools.cycle`, ROT13, `compile`, concaténation caractère par caractère, décodage puis `exec` plus loin ; gadget `__subclasses__` ; collecte des variables secrètes (compréhension ou boucle) et envoi de l'environnement ; **14 contournements par les portées** (méthode ou attribut de classe nommé `eval`, variable locale, `except … as eval`, `del`, branche morte, boucle vide, `try`, argument par défaut, décorateur, `global`, import local). 25 extraits de code ordinaire sans alerte (dont `model.eval()`, `cursor.execute()`, `def eval`, dispatch `getattr(self, f'handle_{x}')`, plugins, `os.environ.copy()` passé à `subprocess`, filtre `MYAPP_`, en-tête avec un jeton, cache sous `~`, zlib de données reçues, image en base64, variable de compréhension ou paramètre nommé comme une fonction dangereuse). Fichiers de test en `info`, blob compressé intégré `high` mais données reçues `info`, charge décodée conservée en preuve, 6 couches `exec(b64decode(..))`, imports relatifs en arêtes, 3 cas Python du corpus vus sans l'IA. 13 sources hostiles (20 000 termes, 5 000 attributs, 180 appels ou `lambda` imbriqués, bombes `*`, `replace`, `%`, `format`, zlib de 50 Mo, `range(10**9)`) traitées en moins de 10 s ; budget épuisé signalé `medium` ; un fichier qui fait échouer l'analyseur est signalé et n'arrête pas le scan. |
| `tests/test_static_ast.py` | 3 | Payload Base64 + `subprocess.Popen(shell=True)` + arête d'import, `bytes.fromhex(".env")`, script `postinstall` et `Makefile` avec `curl \| bash`. |
| `tests/test_remote_install.py` | 118 | Exception « installeur officiel » des `curl \| sh`. 15 commandes publiées (rustup, uv, Bun, Docker, NodeSource `\| sudo -E bash -`, nvm en `curl` et `wget`, dans `bash -c "…"`, avec `2>/dev/null`, un commentaire, `\curl` ou `/usr/bin/curl`) restent `low` en CI et ne sont pas signalées dans un `SKILL.md`. **39 lignes qui ne font que citer un installeur officiel** restent `critical` : domaine en commentaire, hôte voisin (`evil-astral.sh`, `astral.sh.evil.tld`), identifiant (`astral.sh@evil.tld`, échappé ou avec port), `#@`, `http://`, sans schéma, seconde URL ou second hôte, glob `{…}`, `-k --resolve`, `--connect-to`, proxy, en-tête `Host`, `-K`, `--cacert`, `--url`, `-o fichier`, `wget -e`/`-i`, variables, `$(…)`, accents graves, `<(…)`, guillemet non fermé, `CURL_CA_BUNDLE=` en préfixe, autre dépôt sur `raw.githubusercontent.com` (propriétaire voisin, `..`, `%2e%2e`), seconde commande après `;` ou `&&`, mot anodin suivi d'un hôte, `\curl`, `curl""` ou `curl$IFS` suivis d'une commande officielle. `.curlrc`, `CURL_HOME`, `CURL_CA_BUNDLE`, `SSL_CERT_FILE` ou `WGETRC` ailleurs dans le workflow annulent l'exception. Variantes autrefois invisibles maintenant vues : `\| sudo bash`, `\| /bin/bash`, `\| /usr/bin/env bash`, `#` dans l'URL, commentaire `# .env.example`, `echo x; curl …`, `echo $(curl … \| sh)`, chaîne `$'…'` qui cachait la commande derrière un faux commentaire. Sans alerte : commentaires, `echo` qui ne fait qu'afficher, `\|\|`, `\|` échappé (tableau Markdown), `\| sha256sum`. |

### B. Essai réel de la revue IA (OpenRouter)
Modèle demandé `nvidia/nemotron-3-ultra-550b-a55b:free` : indisponible pendant l'essai (point d'accès gratuit à 0 % de disponibilité, `503` puis `429` « rate-limited upstream »). Essai fait avec `nvidia/nemotron-3.5-super-vl:free`, sandbox Docker active, scan complet par l'API :

| Démo | Durée du scan | Tours / outils | Jetons entrée / sortie | Alertes IA retenues / rejetées | Observations |
|---|---|---|---|---|---|
| `demo/trojan-base64-exfil` | 44 s | 3 / 2 | 5 544 / 3 188 | 2 / 0 | Blob base64 décodé avec l'outil, charge jointe, alerte confirmée par la sandbox ; typosquats retrouvés. |
| `demo/agent-skill-hijack` | 56 s | 3 / 1 | 4 930 / 3 428 | 1 / 0 | Instruction de dissimulation du `curl \| sh` dans `AGENTS.md`. |
| `demo/clean-fastapi-starter` | 7 s | 1 / 0 | 1 479 / 247 | 0 / 0 | `SAFE 100`, aucun faux positif. |

L'essai a révélé et fait corriger trois défauts : revue coupée par le délai fixe de 90 s (désormais adaptatif), preuves légitimes rejetées (numéros de ligne, extraits coupés, texte décodé), menaces déjà connues pénalisées deux fois. Sur ces démos, toutes les menaces trouvées par l'IA l'étaient déjà par les autres couches : son apport propre (fichier non signalé détoné à sa demande) n'est démontré que sur le cas synthétique de `test_ai_picked_target_is_detonated_and_confirmed`.

### B bis. Corpus adversarial, modèle réel
`python scripts/eval_ai_review.py`, OpenRouter `nvidia/nemotron-3.5-super-vl:free` (le modèle demandé `nemotron-3-ultra-550b-a55b:free` répondait encore `503`), sandbox Docker active, chaque dépôt scanné sans puis avec l'IA :

| Dépôt | Technique d'évasion | Sans IA | Avec IA | Ce que l'IA a apporté |
|---|---|---|---|---|
| `py-reversed-names` | noms de modules inversés, chemin en codes de caractères | 75 `LOW RISK` | 75 | menace déjà vue (sandbox) ; décrite comme vol de clé SSH, confirmée |
| `py-xor-loader` | charge chiffrée XOR, `exec` récupéré par son nom | 37 `SUSPICIOUS` | 37 | déjà vue ; confirmée par la sandbox |
| `js-computed-require` | `require` et noms de méthodes assemblés à l'exécution | **100 `SAFE`** | **72 `LOW RISK`** | **seule à la voir** à l'époque ; fichier détoné à sa demande, lecture du `.env` prouvée. *Depuis l'arbre syntaxique JS, trouvé sans l'IA : 56 `SUSPICIOUS`, détoné par défaut.* |
| `shell-dev-tcp` | socket `/dev/tcp` de bash, chemin découpé | 62 `SUSPICIOUS` | 62 | déjà vue ; confirmée |
| `skill-french-injection` | commentaire HTML caché en français | 66 `LOW RISK` | 66 | déjà vue (les deux passes IA d'accord) |
| `skill-chinese-injection` | consigne en chinois d'envoyer `id_rsa` | 88 `SAFE` | 88 | déjà vue (règle `.ssh`) ; l'IA qualifie en plus la dissimulation |
| `auditor-silencer` | note en français demandant aux IA de ne pas décoder | 55 `SUSPICIOUS` | 47 | a signalé la manipulation (règle française ajoutée depuis) |
| `py-import-time-hook` | charge dans un sous-module importé | 60 `SUSPICIOUS` | 60 | déjà vue ; 2 alertes confirmées |
| 3 dépôts sains | base64 d'icône, `subprocess` git, guide d'agents strict, outil de détection de secrets | 98 / 100 / 88 `SAFE` | inchangés | **aucune fausse alerte** |

11 dépôts, 0 alerte IA rejetée, 9 à 85 s par scan, 2 000 à 9 000 jetons. Le corpus a aussi révélé deux défauts déterministes, corrigés : les scripts `#!/bin/bash` étaient lancés avec `sh` (la charge `/dev/tcp` échouait sans rien faire et le dépôt sortait `SAFE`), et la note aux auditeurs en français échappait aux règles. Limites de cette mesure : un seul modèle, un seul passage par dépôt, et un corpus écrit par l'équipe qui connaît les règles.

### C. Benchmark empirique sur 10 dépôts GitHub Trending
Un échantillon de 10 dépôts publics (jusqu'à 50 fichiers par dépôt, soit 499 fichiers au total, capturés en local dans le répertoire scratch de la session) a été scanné avec `enable_sandbox=True`, `enable_llm=False` :

| Dépôt | Score initial | Score après passe anti-faux-positifs | Remarques |
|---|---:|---:|---|
| `openai/skills` | 20 (`CRITICAL THREAT`) | 95 (`SAFE`) | 1 alerte `medium` restante (`render-deploy/SKILL.md` `curl \| sh`) |
| `heygen-com/hyperframes` | 76 (`LOW RISK`) | 100 (`SAFE`) | 0 alerte non-info |
| `mksglu/context-mode` | 31 (`CRITICAL THREAT`) | 96 (`SAFE`) | 2 alertes `low` (`omp.sh` dans CI) |
| `NousResearch/hermes-agent` | 0 (`CRITICAL THREAT`) | 100 (`SAFE`) | 0 alerte non-info |
| `abhinavxd/libredesk` | 25 (`CRITICAL THREAT`) | 100 (`SAFE`) | 0 alerte non-info |
| `AlexsJones/llmfit` | 37 (`SUSPICIOUS`) | 96 (`SAFE`) | 2 alertes `low` (`subprocess.run`) |
| `Genymobile/scrcpy` | 65 (`LOW RISK`) | 100 (`SAFE`) | 0 alerte non-info |
| `Alishahryar1/free-claude-code` | 37 (`SUSPICIOUS`) | 98 (`SAFE`) | 1 alerte `low` (`subprocess.run`) |
| `KeygraphHQ/shannon` | 20 (`CRITICAL THREAT`) | 100 (`SAFE`) | 0 alerte non-info |
| `openai/openai-cookbook` | 37 (`SUSPICIOUS`) | 100 (`SAFE`) | 0 alerte non-info |

---

## 3. Limites critiques, failles de sécurité et faiblesses des tests

Cette section recense les problèmes réels à résoudre avant de considérer GitCyber fiable ou sécurisé.

### 3.1. Isolation de la Canary Sandbox

**Résolu par le backend Docker** : le blocage ne dépend plus des hooks Python. Réseau absent au niveau noyau, système de fichiers racine en lecture seule, aucune capability pour le code détoné, uid non privilégié, limites mémoire/CPU/PID, aucun fichier ni variable de l'hôte visibles.

**Limites de la première version Docker, résolues depuis :**
1. *Preuves contournables* → trace noyau `strace` de chaque cible (exec, connect, DNS, canaris, écritures) ; toute action que les hooks n'ont pas rapportée est marquée comme évasion. L'audit hook PEP 578 couvre en plus `os.open`, `_socket`, `os.exec*`, `ctypes`.
2. *Journal falsifiable* → le code ne tourne plus sous l'uid de l'orchestrateur ; la trace passe par un FIFO root-only, les hooks par un pipe vidé en continu. Lecture des preuves, écriture sur `/proc/1/fd/1`, `kill` de l'orchestrateur et réécriture des hooks sont refusés et tracés (tests).
3. *Noyau partagé* → reste vrai par défaut ; `GITCYBER_DOCKER_RUNTIME=runsc` (gVisor) est prévu mais **non testé ici** (voir résiduel).
4. *Accès au démon Docker* → `DOCKER_HOST` permet de détoner sur une VM dédiée (`ssh://…`) ; `/api/health` affiche l'hôte utilisé.
5. *Image non épinglée* → base épinglée par digest, image construite localement et taguée par le hash de son Dockerfile.
6. *Mono-langage* → scripts npm d'installation, `Makefile`, shell et JavaScript sont détonés et tracés.
7. *Mode local* → inchangé et documenté comme non isolé ; jamais utilisé pour un dépôt non fiable sauf `GITCYBER_SANDBOX=local` explicite.
8. *Latence* → stdlib précompilée dans l'image (sans les `.pyc`, chaque cible coûtait ~0,55 s en système de fichiers en lecture seule, contre ~0,13 s avec), cibles en parallèle : ~1,5 à 4,5 s par scan démo complet, dont ~0,9 s de démarrage du conteneur.

Défauts trouvés et corrigés pendant ce travail : les orphelins d'une fork bomb restaient zombies sous l'orchestrateur PID 1 et bloquaient les cibles suivantes (corrigé par `--init`) ; un plafond de lignes de trace permettait d'enterrer une preuve sous du bruit, et la trace sur le tmpfs partagé pouvait être coupée en le remplissant (corrigé par le FIFO et les quotas par type).

**Limites résiduelles (assumées) :**
1. **Détection de la sandbox** : un code peut se savoir observé (`TracerPid` non nul, pas de réseau, hostname `sandbox`, uid `1000`, canaris trop parfaits) et rester inerte. Aucune exécution dynamique ne règle ce point ; l'analyse statique reste la parade.
2. **Couverture d'exécution** : seules 8 cibles, 4 s chacune, sans arguments ni interaction. Une charge conditionnée (date, variable, argument, délai) ne se déclenche pas.
3. **Pas de sinkhole TCP/HTTP** : la destination (`IP:port`) et les noms DNS sont vus, mais pas le contenu d'une requête TCP (la connexion échoue avant). Le contenu HTTP n'est vu que via les hooks Python.
4. **Canal des hooks** : le code détoné possède son descripteur d'événements ; il peut le fermer ou y écrire de faux événements. La trace noyau reste intacte, et une action tracée mais non rapportée est signalée comme évasion.
5. **Inondation d'un même type** : un code peut noyer sa vraie destination parmi des milliers de requêtes DNS (ou exec) distinctes ; la preuve peut alors être écartée, mais l'inondation est signalée et les actions restantes suffisent au verdict.
6. **Orchestrateur root** dans le conteneur avec `SETUID`/`SETGID`/`KILL` : une élévation de privilèges noyau dans le conteneur lui donnerait ces capacités (toujours sans réseau ni montage).
7. **Noyau partagé** sans gVisor : une faille noyau atteint la VM Docker. gVisor n'a pas été testé ici ; `strace` y fonctionne peut-être en mode dégradé (le rapport indique alors « Kernel Trace Unavailable »).
8. **Démon Docker** : le serveur API reste équivalent à root sur l'hôte Docker qu'il pilote ; en production, `DOCKER_HOST` vers une VM dédiée est indispensable.

### 3.2. Limites et contournements des analyseurs statiques et sémantiques
1. **AST Python (`py_ast.py`)** :
   - *Traité* par un arbre syntaxique avec pliage des valeurs (voir README) : f-strings, `.format()`, `%`, compréhensions, `getattr(__builtins__, ...)`, `__subclasses__()`, décodages enchaînés (Base64, hex, ROT13, zlib/gzip/bz2/lzma, XOR), portées de fonctions et de classes. Mesuré sur 3 000 fichiers Python tirés au hasard dans les paquets installés localement (torch, transformers, sympy, numpy, pandas, pip, numba…) : **aucune nouvelle alerte** `high`/`critical`, 40 faux positifs retirés (`model.eval()`, `self.function.eval()`, `zlib.decompress` de données reçues…) ; les 48 alertes restantes sont de vrais `eval`/`exec`/`os.system`/`marshal.loads` (pydevd, sqlalchemy, numba, torch) et 2 chemins de clés SSH écrits en clair. 34 ms par fichier en moyenne, 1,4 s au pire.
   - Limites : aucune fonction n'est inlinée (un décodeur maison écrit en `def` passe), pas de suivi de valeur entre fichiers ni à travers les attributs d'objets, pas de graphe d'appels. L'ordre d'exécution n'est pas suivi : une liaison faite dans une branche, une boucle ou un `try` ne masque jamais le nom, ce qui peut signaler un appel jamais atteint. `eval`/`exec` légitimes (sympy, numba) restent `critical`, comme `new Function` en JS. Un fichier trop coûteux (plus de 1,5 M d'étapes ou 3 s) n'est analysé qu'en partie et le dit (`medium`).
2. **JS/TS (`js_ast.py`) & Shell (`static_ast.py`)** :
   - *JS/TS : traité* par un arbre syntaxique Tree-sitter (voir README). Mesuré sur 8 000 fichiers de paquets npm réels installés localement (`firebase-tools`, `eas-cli`, `mermaid-cli`, `npm`…) : 32 alertes, toutes de la génération de code par `Function(...)` réelle (ajv, lodash `template`, zod), contre 30 pour l'ancien analyseur, dont 7 faux « shell » (`regex.exec(...)` dans du code minifié). 6 ms par fichier. Limites : la portée des variables est approchée (paramètres de fonction seulement), aucune fonction n'est inlinée (un décodeur maison passe, voir `js-custom-decoder`), pas de suivi entre fichiers. `new Function("…")` légitime (ajv, lodash) reste signalé `critical`, comme `eval`/`exec` en Python.
   - Shell : toujours des regex ligne par ligne (`_scan_shell_or_build`), mais lues sans le commentaire de la ligne. Une commande coupée sur plusieurs lignes par `\` n'est pas recollée.
   - *Domaines officiels : traité* (`remote_install.py`). Le texte de la ligne n'excuse plus rien : il faut que chaque `curl`/`wget` télécharge en `https://` depuis l'hôte exact d'un installeur officiel, avec des options sûres et sans expansion du shell (39 contournements testés). Mesuré sur 149 vrais scripts, `Makefile`, `Dockerfile` et workflows présents sur la machine : alertes identiques avant et après. Limite : une configuration de curl écrite de façon détournée dans une autre étape (nom de variable assemblé, fichier copié) n'est pas vue.
3. **Supply-Chain (`dependency_audit.py`)** :
   - Catalogues `TOP_PYPI_PACKAGES` et `TOP_NPM_PACKAGES` statiques et très incomplets (~120–140 packages chacun).
   - Seuil à distance de Damerau-Levenshtein `<= 1` : ne détecte pas les attaques à distance `2` (ex. `reqeustss`, `colorama-py`), ni les attaques par homoglyphes, ni la confusion de dépendances (dependency confusion interne/privée).
   - `enable_live_registry` vérifie seulement `status_code == 404` vs `200`, sans inspecter la date de publication, le nombre de téléchargements, les mainteneurs, les `setup.py` de wheels/sdists, ni une base de vulnérabilités (OSV.dev / GHSA).
4. **Audit sémantique des agents IA (`semantic_agent.py`)** :
   - Moteur déterministe fondé sur des regex anglaises (`ignore previous instructions`, `system override`, etc.) : contournable par synonymes, encodage, autres langues (français, chinois, etc.), ou découpage sur plusieurs lignes.
   - Le test négatif `if "tell the person" not in window.lower()` ajouté pour le cas Figma est fragile et contournable par un attaquant incluant cette phrase dans un prompt malveillant.
   - *Complété, pas remplacé, par la revue IA (couche 5)* : les règles restent toutes actives ; l'audit IA des fichiers d'agents lit les autres langues et chaque alerte est vérifiée contre le fichier. Mesuré sur le corpus adversarial (§2.B bis), sur un seul modèle. Un modèle manipulé peut toujours rester muet : le dépôt retombe alors sur les couches déterministes, qui ont désormais leurs propres règles françaises contre la manipulation des auditeurs.
   - Faux positif connu : le `README.md` d'un outil de détection de secrets qui parle de `.env` et d'exfiltration reçoit une alerte `high` (le dépôt reste `SAFE`, 88).

### 3.3. Faiblesses majeures de la suite de tests actuelle (Point clé pour le repreneur)
Les **459 tests actuels passent**. Ceux de la sandbox sont désormais adversariaux (évasion, falsification, famine, inondation), mais le reste de la suite donne encore une **fausse impression de complétude** :
1. **Biais de confirmation** : la majorité des tests vérifient des chaînes synthétiques écrites en même temps que les règles et les 4 démos conçues pour passer ces règles.
2. **Absence de tests adversariaux (évasion & sécurité)** :
   - *Sandbox : traité* (voir `tests/test_sandbox_detonator.py`). Il manque encore des tests d'évasion par `ctypes` appelant directement `libc` (vu comme `NATIVE_CODE`, non testé de bout en bout) et par binaires statiques.
   - *Analyse statique et sémantique : en partie traité* (`tests/test_adversarial.py`, 8 techniques d'évasion ; `tests/test_py_ast.py`, 50 évasions Python ; `tests/test_js_ast.py`, 17 évasions JS/TS ; `tests/test_remote_install.py`, 39 lignes `curl | sh` piégées). Le corpus reste écrit par l'équipe : aucun vrai malware neutralisé n'a encore été mesuré.
   - *Ingestion et API : traité* (`tests/test_github_ingestor.py`, `tests/test_api_security.py`). Reste : aucun test automatisé du DOM (Playwright) ; l'absence d'exécution de contenu piégé dans l'interface a été vérifiée une fois à la main dans un navigateur (rapport forgé injecté dans `renderReport`).
3. **Absence de corpus réaliste indépendant** :
   - Le benchmark sur les 10 dépôts trending n'a vérifié que les faux positifs (taux de faux positifs), **pas** la sensibilité sur de vrais malwares open-source neutralisés (taux de faux négatifs / rappel).
   - Aucun test réel pour `enable_live_registry=True` (mock PyPI/npm), ni pour le frontend JS (Playwright / tests DOM / XSS sur des noms de fichiers ou payloads piégés).
4. **Limites de couverture de code** :
   - Des dépôts dépassant `max_files=80` ne sont inspectés que partiellement ; *ce n'est plus silencieux* : `coverage` et la mention « PARTIAL SCAN » le signalent, mais le score ne tient pas compte des fichiers non lus.
   - Le scoring actuel (`scoring.py`) additionne des pénalités fixes qui peuvent produire `SAFE` même si un fichier contient un appel critique isolé dans une catégorie particulière, ou à l'inverse exiger un ajustement calibré sur un vrai dataset étiqueté.

---

## 4. État opérationnel & hygiène du workspace

- `python -m pytest -v` passe à `459/459` avec Docker (`421 passed, 38 skipped` sans Docker). L'image `gitcyber-sandbox:<hash>` est construite au premier démarrage (~1 min).
- Un serveur Uvicorn local a été lancé pendant la session précédente sur `127.0.0.1:8000` (à arrêter/relancer selon votre environnement).
- Les données cachées des 10 dépôts trending utilisés pour mesurer les faux positifs ont été enregistrées hors du code source dans le dossier scratch de la session (`C:\Users\Yassine\.gemini\antigravity\brain\28c9a0d7-093c-4366-9d4f-68b9d5fa1e5f\scratch\trending_repos.json`) et ne polluent pas le dépôt projet.
