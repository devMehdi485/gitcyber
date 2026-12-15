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
5. Détonation contrôlée des scripts Python dans une **Canary Sandbox** isolée contenant de faux secrets appâts (`.env`, `~/.ssh/id_rsa`, `~/.aws/credentials`, `CANARY_AWS_KEY`) et des hooks runtime (`sitecustomize.py`) bloquant tout accès réseau, exécution shell ou lecture hors bac à sable.
6. Calcul d'un score de confiance (`0–100`), génération d'un graphe **Mermaid.js** (`flowchart LR`) et d'un badge SVG dynamique.

**English:**
GitCyber is a zero-install web security auditing and behavioral detonation platform for GitHub repositories and AI agent skill packs. It combines static AST & obfuscation analysis, supply-chain dependency auditing, semantic prompt-injection checks, and a Python Canary Sandbox into an interactive Mermaid.js threat graph.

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
│   ├── pipeline.py                        # Orchestrateur asynchrone 6 étapes + SCAN_CACHE en mémoire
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
│       ├── docker_backend.py              # Conteneur Docker verrouillé (sans réseau, lecture seule, sans capabilities)
│       ├── sitecustomize_template.py      # Template sitecustomize.py (hooks builtins.open, socket, urllib, subprocess...)
│       └── detonator.py                   # Sélection des cibles .py, choix du backend (docker/local) & corrélation
├── frontend/
│   ├── index.html                         # Interface Cyber-Lab (Tailwind CDN + Mermaid.js v11 CDN)
│   ├── styles.css                         # Thème sombre, grille cyber, surlignage de lignes
│   └── app.js                             # Contrôleur vanilla JS (i18n FR/EN, SSE, rendu Mermaid, inspecteur de code)
└── tests/
    ├── __init__.py
    ├── test_api.py                        # Tests d'intégration FastAPI (health, demos, scan, SSE, badge, URL directe)
    ├── test_dependency_audit.py           # Tests typosquatting & URLs non vérifiées
    ├── test_false_positives.py            # Non-régression sur faux positifs issus de dépôts GitHub réels
    ├── test_graph_and_scoring.py          # Tests graphe Mermaid, scoring et badge SVG
    ├── test_sandbox_detonator.py          # Tests de détonation Canary Sandbox & blocage d'évasion disque
    ├── test_semantic_agent.py             # Tests prompt injection, commentaires HTML & mcp.json
    └── test_static_ast.py                 # Tests AST Python, décodage Base64/Hex, package.json & Makefile
```

---

## 3. Flux de données du pipeline (`backend/pipeline.py`)

Lors d'un appel à `run_scan(ScanRequest)`, le pipeline exécute 6 étapes séquentielles (avec émission d'événements de progression pour le stream SSE) :

1. **Ingestion (`github_ingestor.py` / `demo_repos.py`)**
   - `parse_repo_identifier()` accepte `https://github.com/owner/repo`, `https://gitcyber.dev/owner/repo`, `owner/repo` ou `demo/<slug>`.
   - Si le préfixe est `demo/`, `get_demo_repo()` retourne immédiatement les fichiers virtuels sans réseau.
   - Sinon, `fetch_repository()` interroge `api.github.com/repos/{owner}/{repo}/git/trees/{branch}?recursive=1`, filtre les binaires/dossiers ignorés (`.git`, `node_modules`, lockfiles, etc.), trie les fichiers par priorité sécurité (`build` > `agent_instruction` > `dependency` > `code` > `config` > `doc`), plafonne à `max_files` (défaut `80`, max `200`, max `150 Ko`/fichier) et télécharge le brut via `raw.githubusercontent.com`.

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

5. **Couche 2 — Détonation Canary Sandbox (`sandbox/detonator.py`, `sandbox/docker_backend.py`)**
   - Sélectionne jusqu'à 8 fichiers `.py` prioritaires (`setup.py`, entrypoints, fichiers ayant des alertes statiques).
   - **Backend `docker` (par défaut)** : un conteneur jetable par scan (`python:3.12-slim`) lancé avec `--network none`, `--read-only`, `--cap-drop ALL`, `--security-opt no-new-privileges`, `--user 65534:65534` (`nobody`), `--pids-limit 128`, `--memory 512m`, `--cpus 1`, `--ipc none`, et des `tmpfs` `noexec,nosuid` pour `/sandbox` et `/tmp`. Aucun dossier de l'hôte n'est monté et aucune variable d'environnement de l'hôte n'est transmise : les fichiers du dépôt, les secrets canaris et les hooks arrivent par `stdin` dans un bundle JSON ; le résultat repart sur `stdout`, encadré par un nonce aléatoire connu seulement de l'orchestrateur interne. C'est le noyau qui bloque réseau, écriture et escalade ; les hooks ne servent plus qu'à **tracer** (fichier:ligne, cible, jeton canari).
   - Chaque cible tourne dans son propre groupe de processus (`timeout=4.0s`), tué après exécution pour éliminer les processus d'arrière-plan. Une limite de temps globale détruit le conteneur (`docker rm -f`) s'il dépasse.
   - Si une dépendance tierce n'est pas installée, le runner relance la cible avec des modules factices (`_MissingDependencyFinder`) afin que la charge placée après les `import` s'exécute quand même.
   - `sitecustomize.py` intercepte `builtins.open`, `io.open`, `socket.*`, `urllib.request.urlopen`, `http.client.HTTPConnection.request`, `subprocess.Popen`, `os.system`, `os.popen`, `os.remove`, `os.unlink`, `shutil.rmtree`, enregistre les événements dans `events.jsonl` avec `fichier:ligne` et corrèle les lectures canaris suivies de tentatives de sortie.
   - **Politique (`GITCYBER_SANDBOX`)** : `auto` (défaut) = Docker si disponible ; sinon seuls les dépôts démo intégrés sont exécutés avec les hooks locaux, et les dépôts GitHub réels **ne sont pas exécutés** (alerte `info` « Canary Sandbox Skipped »). `docker` = jamais d'exécution sur l'hôte. `local` = hooks sur l'hôte, développement uniquement (**pas une isolation**). Le backend utilisé est renvoyé dans `ScanReport.sandbox_backend` et affiché dans l'onglet Sandbox.

6. **Graphe, Score & Cache (`graph_builder.py`, `scoring.py`, `pipeline.py`)**
   - `compute_score()` soustrait des pénalités plafonnées par couche (`static_penalty <= 45`, `dependency_penalty <= 30`, `semantic_penalty <= 35`, `sandbox_penalty <= 60`) pour produire un score `0–100` et un verdict (`SAFE`, `LOW RISK`, `SUSPICIOUS`, `CRITICAL THREAT`).
   - `build_security_graph()` génère le code Mermaid `flowchart LR`.
   - Le rapport est stocké dans le dictionnaire en mémoire `SCAN_CACHE`.

---

## 4. API & Mode URL directe (`backend/main.py`)

| Méthode & Route | Description |
|---|---|
| `GET /api/health` | Retourne `{"status": "ok", "service": "GitCyber", "version": "2.0.0"}`. |
| `GET /api/demos` | Liste les 4 scénarios démo (`DEMO_SCENARIOS`). |
| `POST /api/scan` | Lance un scan complet à partir d'un JSON `ScanRequest` (`repo_url`, `enable_sandbox`, `enable_live_registry`, `enable_llm`, `max_files`). |
| `GET /api/scan/stream` | Flux SSE (`text/event-stream`) émettant `event: progress` puis `event: complete` (ou `event: error`). |
| `GET /api/badge/{owner}/{repo}.svg` | Retourne un badge SVG depuis `SCAN_CACHE` (ou lance un scan pour les démos ; sinon badge `UNSCANNED`). |
| `GET /` | Sert `frontend/index.html`. |
| `GET /{owner}/{repo}` | Mode raccourci URL directe (sert `frontend/index.html` qui lance automatiquement le scan de `owner/repo`). |

Documentation OpenAPI interactive disponible sur `/docs` lorsque le serveur tourne.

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
| `GITCYBER_SANDBOX_IMAGE` | Image Docker de détonation (défaut : `python:3.12-slim`, téléchargée au premier scan). |
| `GITCYBER_DOCKER_RUNTIME` | Runtime Docker optionnel, ex. `runsc` pour gVisor (noyau en espace utilisateur entre le conteneur et l'hôte). |

---

## 6. Lancement rapide & Tests

```powershell
# Installation des dépendances
pip install -r requirements.txt

# Docker Desktop / Docker Engine doit tourner pour détoner des dépôts réels
docker pull python:3.12-slim

# Lancer le serveur web (interface + API)
python -m uvicorn backend.main:app --host 127.0.0.1 --port 8000 --reload

# Exécuter la suite de tests actuelle
python -m pytest -v
```

> **Important pour la reprise :** Consultez impérativement [`STATUS.md`](STATUS.md) pour connaître l'état exact de ce qui est vérifié, les limites critiques de sécurité du bac à sable actuel et les faiblesses de la couverture de tests avant toute mise en production ou poursuite du développement. Voir aussi [`IMPROVEMENTS.md`](IMPROVEMENTS.md) pour le backlog technique.
