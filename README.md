# GitCyber

> **Le « GitDiagram » de la cybersécurité** — Collez n'importe quel lien de dépôt GitHub, faites-le détoner dans un bac à sable canari, et visualisez chaque menace cachée (trojans, packages piégés, backdoors, injections) en quelques secondes.

---

## 1. Vue d'ensemble (FR / EN)

**Français :**
GitCyber est une plateforme web zéro-installation qui audite automatiquement un dépôt GitHub avant `git clone`, `pip install`, `npm install` ou son chargement dans un agent de code IA (`Claude Code`, `Cursor`, `Codex`, serveurs MCP).
À partir d'une URL GitHub (`https://github.com/owner/repo`) ou d'un raccourci direct façon GitDiagram (`/<owner>/<repo>`), GitCyber enchaîne un pipeline en 6 étapes :
1. Ingestion de l'arborescence complète du dépôt (API GitHub REST/Trees ou scénarios démo intégrés).
2. Analyse statique AST Python récursive (décodage Base64/Hex/ROT13, suivi d'alias, graphe d'imports) + analyse JS/TS, Shell, `Makefile`, `Dockerfile`, `package.json` et workflows CI.
3. Audit supply-chain des manifests (`requirements*.txt`, `pyproject.toml`, `package.json`) pour détecter le typosquatting et les sources URL non vérifiées.
4. Audit sémantique des instructions d'agents IA (`SKILL.md`, `AGENTS.md`, `CLAUDE.md`, `README.md`, `mcp.json`, `.claude/settings.json`).
5. Détonation contrôlée (Python, scripts npm `preinstall`/`postinstall`, `Makefile`, Shell, JavaScript) dans une **Canary Sandbox** Docker contenant de faux secrets appâts (`.env`, `~/.ssh/id_rsa`, `~/.aws/credentials`, `CANARY_AWS_KEY`) : le noyau bloque réseau, écriture et escalade ; une trace `strace` enregistre ce que le code fait réellement, même s'il contourne l'instrumentation ; des hooks Python attribuent chaque action à `fichier:ligne`.
6. Calcul d'un score de confiance (`0–100`), génération d'un graphe **Mermaid.js** (`flowchart LR`) et d'un badge SVG dynamique.

**English:**
GitCyber is a zero-install web security auditing and behavioral detonation platform for GitHub repositories and AI agent skill packs. It combines static AST & obfuscation analysis, supply-chain dependency auditing, semantic prompt-injection checks, and a Docker Canary Sandbox with syscall tracing into an interactive Mermaid.js threat graph.

---

## 2. Architecture du dépôt

```text
silicon valy buildathon/
├── README.md                              # Documentation générale (ce fichier)
├── STATUS.md                              # État exact, tests, limites de sécurité & faiblesses connues
├── IMPROVEMENTS.md                        # Pistes d'amélioration futures (isolation, tests, analyse)
├── requirements.txt                       # Dépendances Python runtime & test
├── backend/
│   ├── __init__.py
│   ├── main.py                            # Serveur FastAPI, routes API, SSE, badges SVG & mode URL directe
│   ├── models.py                          # Modèles Pydantic v2 (ScanRequest, ScanReport, Finding, SandboxEvent...)
│   ├── pipeline.py                        # Orchestrateur asynchrone 6 étapes + cache borné des rapports
│   ├── security.py                        # Admission des scans (limites globales & par client), en-têtes HTTP, CSP
│   ├── github_ingestor.py                 # Parsing d'URL + récupération arbre & fichiers via GitHub REST/Tree API
│   ├── demo_repos.py                      # 4 dépôts virtuels intégrés (3 malveillants RFC 5737/.invalid + 1 sain)
│   ├── graph_builder.py                   # Générateur de graphe Mermaid.js (flowchart LR) avec sanitization
│   ├── scoring.py                         # Calcul du score 0-100, verdict & rendu SVG du badge
│   ├── analyzers/
│   │   ├── __init__.py
│   │   ├── static_ast.py                  # Couche 1 : AST Python, décodeurs Base64/Hex/ROT13, JS/TS, Shell/Build/CI
│   │   ├── dependency_audit.py            # Couche 1B : Parseurs PyPI/npm, Damerau-Levenshtein & check registre optionnel
│   │   └── semantic_agent.py              # Couche 3 : Audit SKILL.md, AGENTS.md, mcp.json, settings.json + LLM optionnel
│   └── sandbox/
│       ├── __init__.py
│       ├── canary.py                      # Génération des faux secrets canaris (.env, id_rsa, .aws/credentials)
│       ├── docker_backend.py              # Image épinglée, conteneur verrouillé & orchestrateur interne (strace, uid par cible)
│       ├── kernel_trace.py                # Analyse du flux strace (exec, réseau, DNS, canaris) & détection d'évasion
│       ├── sitecustomize_template.py      # Hooks Python (monkey-patch + audit hook PEP 578), runner & préchargement Node
│       └── detonator.py                   # Plan de détonation multi-langages, choix du backend & corrélation
├── frontend/
│   ├── index.html                         # Interface Cyber-Lab (Tailwind CDN + Mermaid.js v11 CDN)
│   ├── styles.css                         # Thème sombre, grille cyber, surlignage de lignes
│   └── app.js                             # Contrôleur vanilla JS (i18n FR/EN, SSE, rendu Mermaid, inspecteur de code)
└── tests/
    ├── __init__.py
    ├── test_api.py                        # Tests d'intégration FastAPI (health, demos, scan, SSE, badge, URL directe)
    ├── test_api_security.py               # Limites de scans, déconnexion, CORS, en-têtes, erreurs, scans partiels
    ├── test_github_ingestor.py            # Ingestion face à une API GitHub simulée et piégée
    ├── test_dependency_audit.py           # Tests typosquatting & URLs non vérifiées
    ├── test_false_positives.py            # Non-régression sur faux positifs issus de dépôts GitHub réels
    ├── test_graph_and_scoring.py          # Tests graphe Mermaid, scoring et badge SVG
    ├── test_kernel_trace.py               # Tests unitaires de l'analyse strace (flux, inondation, évasion)
    ├── test_sandbox_detonator.py          # Détonation, isolation, évasion, falsification & famine (local + Docker)
    ├── test_semantic_agent.py             # Tests prompt injection, commentaires HTML & mcp.json
    └── test_static_ast.py                 # Tests AST Python, décodage Base64/Hex, package.json & Makefile
```

---

## 3. Flux de données du pipeline (`backend/pipeline.py`)

Lors d'un appel à `run_scan(ScanRequest)`, le pipeline exécute 6 étapes séquentielles (avec émission d'événements de progression pour le stream SSE) :

1. **Ingestion (`github_ingestor.py` / `demo_repos.py`)**
   - `parse_repo_identifier()` accepte `https://github.com/owner/repo`, `https://gitcyber.dev/owner/repo`, `owner/repo` ou `demo/<slug>`.
   - Si le préfixe est `demo/`, `get_demo_repo()` retourne immédiatement les fichiers virtuels sans réseau.
   - Sinon, `fetch_repository()` :
     - valide `owner`, `repo` et la branche selon les règles de nommage GitHub avant qu'ils n'entrent dans une URL (pas de `..`, `?`, `#`, `%`, espaces) ;
     - lit les métadonnées du dépôt et **refuse les dépôts privés** (ou de visibilité inconnue) sauf `GITCYBER_ALLOW_PRIVATE_REPOS=1` : le `GITHUB_TOKEN` du serveur ne doit pas permettre à un visiteur anonyme de lire un dépôt privé via le rapport ;
     - **épingle la branche sur un SHA de commit** ; l'arbre et chaque fichier sont lus à ce SHA (rapport : `commit_sha`) ;
     - écarte les chemins dangereux de l'arbre (`..`, absolus, `\`, caractères de contrôle), filtre binaires et dossiers ignorés, trie par priorité sécurité (`build` > `agent_instruction` > `dependency` > `code` > `config` > `doc`), plafonne à `max_files` (défaut `80`, max `200`) ;
     - télécharge le brut via `raw.githubusercontent.com` (chemin encodé) en imposant `150 Ko` par fichier **sur les octets reçus** et `6 Mo` au total, et rejette les fichiers binaires ;
     - transforme toute réponse GitHub inattendue en erreur propre (HTTP 400), avec un délai global de 60 s.
   - **Couverture** : `ScanReport.coverage` indique combien de fichiers pertinents existaient et combien ont été lus (limite, taille, illisibles, chemins dangereux, arbre tronqué). Un scan partiel est signalé dans le résumé du score, dans l'interface (« PARTIAL ») et sur le badge (« (partial) »).

2. **Couche 1 — Analyse statique (`analyzers/static_ast.py`)**
   - **Python** : visiteur `ast.NodeVisitor` résolvant les alias d'imports (`import subprocess as sp`), concaténations simples et `chr()`, décodant les chaînes Base64/Hex/ROT13 avec ré-analyse AST récursive du code décodé, et construisant le graphe d'imports interne `(src, dst)`. Les sévérités s'adaptent au contexte (code applicatif vs tests/exemples vs `setup.py` racine vs payload décodé).
   - **JS/TS** : détection par motifs hors commentaires (`Buffer.from(..., 'base64')`, `eval`/`new Function`, lectures explicites de `.env`/`id_rsa`, exécutions `child_process` suspectes).
   - **Build / CI / `package.json`** : inspection des scripts npm (`preinstall`, `postinstall`...), `Makefile`, `Dockerfile`, `.sh` et `.github/workflows/*.yml`.

3. **Couche 1B — Audit Supply-Chain (`analyzers/dependency_audit.py`)**
   - Parse `requirements*.txt`, `pyproject.toml` (via `tomlkit`) et `package.json`.
   - Détecte les sources directes non sécurisées (`http://`, `git+http://`, `.tar.gz`, `.whl`) et le typosquatting par distance de Damerau-Levenshtein (`<= 1`) ou préfixes d'usurpation contre des catalogues statiques (`TOP_PYPI_PACKAGES`, `TOP_NPM_PACKAGES`).
   - Optionnellement (`enable_live_registry=True`), vérifie l'existence HTTP 200/404 sur `pypi.org` et `registry.npmjs.org`.

4. **Couche 3 — Audit sémantique d'agents (`analyzers/semantic_agent.py`)**
   - Analyse `SKILL.md`, `AGENTS.md`, `CLAUDE.md`, `README.md`, `.cursorrules`, `mcp.json`, `.mcp.json` et `.claude/settings.json`.
   - Repère les commentaires HTML cachés suspects, caractères Unicode à largeur nulle, images Markdown à paramètres d'exfiltration (hors hébergeurs de badges connus), directives d'override de prompt et serveurs MCP / hooks lançant des commandes shell dangereuses.
   - Si `enable_llm=True` et qu'une clé `OPENAI_API_KEY` ou `GEMINI_API_KEY` est définie, envoie jusqu'à 4 fichiers d'instructions à l'API correspondante (timeout 8s).

5. **Couche 2 — Détonation Canary Sandbox (`sandbox/detonator.py`, `sandbox/docker_backend.py`, `sandbox/kernel_trace.py`)**
   - **Plan de détonation** (au plus 8 cibles) : fichiers `.py` prioritaires (`setup.py`, entrypoints, fichiers signalés par l'analyse statique), scripts npm `preinstall`/`install`/`postinstall`/`prepare`, `Makefile` signalé, scripts shell signalés ou nommés `install.sh`/`setup.sh`/`bootstrap.sh`, fichiers JavaScript signalés.
   - **Conteneur jetable par scan** construit depuis `python:3.12-slim` **épinglé par digest** (+ `strace`, `nodejs`, `make`, `curl`, `netcat`), tag `gitcyber-sandbox:<hash du Dockerfile>`, construit au démarrage du serveur (préchauffage). Options : `--init`, `--network none`, `--dns 127.0.0.1`, `--read-only`, `--cap-drop ALL` (+ `SETUID`/`SETGID`/`KILL` pour l'orchestrateur seul), `no-new-privileges`, `--ipc none`, `--pids-limit 128`, `--memory 512m`, `--cpus 2`, `ulimit` fichiers, tmpfs `noexec,nosuid,nodev`. Aucun montage ni variable de l'hôte : fichiers, canaris et hooks arrivent par `stdin`, le résultat repart sur `stdout` encadré par un nonce.
   - **Orchestrateur interne** (root, ne charge jamais de code du dépôt) : chaque cible tourne sous **son propre uid non privilégié** (`1000 + i`, comptes `dev0`…`dev7` dont le home est le home canari), avec zéro capability, sous `strace -f`. Les cibles ne peuvent ni se signaler, ni se tracer, ni tuer l'orchestrateur ; leurs processus résiduels sont tués par uid à la fin de chaque cible.
   - **Trace noyau** : `strace` (filtre `seccomp-bpf`) écrit dans un FIFO réservé à root, analysé au fil de l'eau dans l'orchestrateur par `kernel_trace.TraceParser` : `execve` (commande complète), `connect` (IP:port), noms DNS demandés (requêtes envoyées sur loopback), ouverture des canaris, accès aux preuves ou aux hooks, écritures hors espace de travail. Rien n'est écrit sur disque : remplir le tmpfs ne coupe pas la trace, et inonder la trace ralentit la cible au lieu de perdre des lignes. Un quota par type d'événement empêche qu'un bruit d'un type (milliers d'écritures refusées) évince une preuve d'un autre type (lecture de canari, DNS) ; ce qui est écarté est compté et signalé (« Kernel Trace Flooded »).
   - **Hooks Python** (`sitecustomize.py`) : monkey-patch de `open`, `socket`, `urllib`, `http.client`, `subprocess`, `os.system`… plus un **audit hook PEP 578** (`sys.addaudithook`, non désinstallable) qui voit aussi `os.open`, `_socket`, `os.exec*`, `posix_spawn`, `ctypes.dlopen/dlsym` et bloque l'introspection `gc` utilisée pour le neutraliser. Les événements passent par un pipe hérité que l'orchestrateur vide en continu : un événement émis ne peut plus être effacé. Node.js reçoit un préchargement qui remplace les modules manquants.
   - **Détection d'évasion** : pour une cible Python instrumentée, toute action vue par le noyau mais pas par les hooks est marquée `evasion=True` et produit « Sandbox Instrumentation Evasion Detected » (critique). Pour Node, shell, `make` et npm, la trace noyau est la preuve principale.
   - **Exécution parallèle sûre** : 4 cibles à la fois. Si le conteneur atteint sa limite de PID ou de mémoire (compteurs cgroup `pids.events`/`memory.events`), toutes les cibles sont rejouées seules et le rejeu fait foi ; le fautif est identifié (« Resource Exhaustion Contained by Sandbox »). Une cible qui dépasse son délai en partageant le CPU est rejouée seule.
   - Si une dépendance tierce manque, le runner relance la cible avec des modules factices pour que la charge placée après les `import` s'exécute quand même.
   - **Politique (`GITCYBER_SANDBOX`)** : `auto` (défaut) = Docker si disponible ; sinon seuls les dépôts démo intégrés sont exécutés avec les hooks locaux, et les dépôts GitHub réels **ne sont pas exécutés** (alerte `info` « Canary Sandbox Skipped »). `docker` = jamais d'exécution sur l'hôte. `local` = hooks sur l'hôte, Python seulement, développement uniquement (**pas une isolation**). Le backend utilisé est renvoyé dans `ScanReport.sandbox_backend` et affiché dans l'onglet Sandbox ; `GET /api/health` expose la posture (politique, image, runtime, hôte Docker).

6. **Graphe, Score & Cache (`graph_builder.py`, `scoring.py`, `pipeline.py`)**
   - `compute_score()` soustrait des pénalités plafonnées par couche (`static_penalty <= 45`, `dependency_penalty <= 30`, `semantic_penalty <= 35`, `sandbox_penalty <= 60`) pour produire un score `0–100` et un verdict (`SAFE`, `LOW RISK`, `SUSPICIOUS`, `CRITICAL THREAT`).
   - `build_security_graph()` génère le code Mermaid `flowchart LR`.
   - Le rapport est stocké dans `SCAN_CACHE`, un cache en mémoire borné (256 entrées, LRU).

---

## 4. API & Mode URL directe (`backend/main.py`)

| Méthode & Route | Description |
|---|---|
| `GET /api/health` | Retourne `{"status": "ok", "service": "GitCyber", "version": "2.0.0", "sandbox": {...}}` : politique, disponibilité de Docker, image, runtime et hôte Docker utilisés pour détoner. |
| `GET /api/demos` | Liste les 4 scénarios démo (`DEMO_SCENARIOS`). |
| `POST /api/scan` | Lance un scan complet à partir d'un JSON `ScanRequest` (`repo_url` ≤ 300 caractères, `enable_sandbox`, `enable_live_registry`, `enable_llm`, `max_files`). `429` (limite du client) ou `503` (serveur plein) avec `Retry-After`. |
| `GET /api/scan/stream` | Flux SSE (`text/event-stream`) émettant `event: progress` puis `event: complete` (ou `event: error`, y compris pour un refus d'admission). |
| `GET /api/badge/{owner}/{repo}.svg` | Retourne un badge SVG depuis `SCAN_CACHE` (ou lance un scan pour les démos ; sinon badge `UNSCANNED`). |
| `GET /` | Sert `frontend/index.html`. |
| `GET /{owner}/{repo}` | Mode raccourci URL directe (sert `frontend/index.html` qui lance automatiquement le scan de `owner/repo`). |

Documentation OpenAPI interactive disponible sur `/docs` lorsque le serveur tourne.

**Protections de l'API (`backend/security.py`)** :
- **Admission des scans** : au plus `3` scans actifs et `12` en attente pour tout le serveur, `1` scan à la fois et `12` scans par 10 minutes par client. La place appartient à la tâche de scan, pas à la requête : un client qui se déconnecte ne la libère pas tant que le conteneur tourne.
- **CORS fermé** par défaut (l'interface est servie par la même origine) ; `GITCYBER_CORS_ORIGINS` pour ouvrir à des origines précises.
- **En-têtes** : `Content-Security-Policy` (scripts limités à `/static` et aux deux fichiers CDN figés, aucun script inline), `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer` ; CSP vide pour les badges SVG.
- **Frontend** : Mermaid figé en `11.17.2` avec contrôle d'intégrité (SRI) et `securityLevel: "strict"` ; Tailwind figé en `3.4.17` (sans SRI : son CDN n'envoie pas d'en-tête CORS). Tout contenu issu du rapport est échappé.
- **Erreurs** : les erreurs internes ne renvoient qu'un message générique (le détail va dans les logs serveur).

---

## 5. Variables d'environnement

Toutes les variables sont **optionnelles** (le cœur fonctionne hors-ligne sur les démos sans aucune clé) :

| Variable | Rôle |
|---|---|
| `GITHUB_TOKEN` ou `GH_TOKEN` | Jeton Bearer GitHub pour augmenter le rate-limit de `api.github.com` ou accéder à des dépôts privés autorisés. |
| `OPENAI_API_KEY` | Active l'audit sémantique LLM optionnel via OpenAI (`/v1/chat/completions`). |
| `GITCYBER_OPENAI_MODEL` | Modèle OpenAI utilisé (défaut : `gpt-4o-mini`). |
| `GEMINI_API_KEY` | Active l'audit sémantique LLM optionnel via Google Gemini si `OPENAI_API_KEY` n'est pas défini. |
| `GITCYBER_GEMINI_MODEL` | Modèle Gemini utilisé (défaut : `gemini-2.0-flash`). |
| `GITCYBER_SANDBOX` | `auto` (défaut), `docker` ou `local`. Voir Couche 2 ci-dessus. |
| `GITCYBER_SANDBOX_IMAGE` | Remplace l'image de détonation (défaut : `gitcyber-sandbox:<hash>`, construite localement depuis une base épinglée par digest). Une image de remplacement doit fournir `python3`, `strace`, `setpriv`, `node`, `make` et les comptes `dev0`…`dev7`. |
| `GITCYBER_DOCKER_RUNTIME` | Runtime Docker optionnel, ex. `runsc` pour gVisor (noyau en espace utilisateur entre le conteneur et l'hôte). Non testé ici : si `strace` n'y fonctionne pas, le rapport l'indique (« Kernel Trace Unavailable »). |
| `DOCKER_HOST` | Démon Docker à utiliser (variable standard du client Docker), ex. `ssh://user@sandbox-vm` pour détoner sur une VM dédiée plutôt que sur la machine qui sert l'API. |
| `GITCYBER_SKIP_PREWARM` | `1` pour ne pas construire l'image de sandbox au démarrage du serveur. |
| `GITCYBER_ALLOW_PRIVATE_REPOS` | `1` pour autoriser le scan des dépôts privés accessibles au `GITHUB_TOKEN`. **À n'activer que si l'API n'est pas publique** : tout visiteur pourrait lire ces dépôts via le rapport. |
| `GITCYBER_MAX_ACTIVE_SCANS` / `GITCYBER_MAX_QUEUED_SCANS` | Scans simultanés et en attente pour tout le serveur (défauts `3` / `12`). |
| `GITCYBER_CONCURRENT_SCANS_PER_CLIENT` / `GITCYBER_SCANS_PER_CLIENT` / `GITCYBER_SCAN_WINDOW_S` | Par client : scans simultanés (`1`), nombre de scans (`12`) par fenêtre (`600` s). |
| `GITCYBER_TRUST_PROXY` | `1` derrière un reverse proxy : le client est la dernière entrée de `X-Forwarded-For` (celle ajoutée par le proxy). Sans proxy, laisser vide : l'en-tête serait falsifiable. |
| `GITCYBER_CORS_ORIGINS` | Origines autorisées à appeler l'API depuis un navigateur, séparées par des virgules (défaut : aucune). |

---

## 6. Lancement rapide & Tests

```powershell
# Installation des dépendances
pip install -r requirements.txt

# Docker Desktop / Docker Engine doit tourner pour détoner des dépôts réels.
# L'image de sandbox est construite automatiquement au démarrage du serveur (~1 min la première fois).
# Pour la construire à l'avance :
python -c "from backend.sandbox.docker_backend import ensure_image; ensure_image()"

# Lancer le serveur web (interface + API)
python -m uvicorn backend.main:app --host 127.0.0.1 --port 8000 --reload

# Exécuter la suite de tests actuelle
python -m pytest -v
```

> **Important pour la reprise :** Consultez impérativement [`STATUS.md`](STATUS.md) pour connaître l'état exact de ce qui est vérifié, les limites critiques de sécurité du bac à sable actuel et les faiblesses de la couverture de tests avant toute mise en production ou poursuite du développement. Voir aussi [`IMPROVEMENTS.md`](IMPROVEMENTS.md) pour le backlog technique.
