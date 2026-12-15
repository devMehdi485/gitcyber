# STATUS.md — État actuel du projet GitCyber (Document de passation)

**Date du relevé :** 2026-12-15  
**Statut :** **Prototype MVP figé** (développement mis en pause pour audit sécurité, durcissement d'isolation et refonte/renforcement des tests).  
**Environnement vérifié :** Windows (PowerShell 5.1), Python `3.14.6`, FastAPI + Uvicorn + pytest `9.2.0`.

Ce document décrit **factuellement** où en est le code aujourd'hui, ce qui a été vérifié, et surtout **quelles sont les failles de sécurité, limites architecturales et insuffisances des tests actuels** pour permettre à un autre développeur ou agent IA de reprendre sainement.

---

## 1. Inventaire exact de ce qui est implémenté aujourd'hui

### Backend (`backend/`)
- **Serveur & API (`backend/main.py`)** : FastAPI fonctionnel avec routes `/api/health`, `/api/demos`, `/api/scan`, `/api/scan/stream` (SSE), `/api/badge/{owner}/{repo}.svg`, `/docs`, `/` et catch-all `/{owner}/{repo}`.
- **Persistance / Cache (`backend/pipeline.py`)** : aucun stockage disque/BDD. `SCAN_CACHE` est un `dict` Python en mémoire vive non borné, réinitialisé à chaque redémarrage du serveur.
- **Ingestion (`backend/github_ingestor.py`, `backend/demo_repos.py`)** :
  - 4 dépôts virtuels intégrés (`demo/trojan-base64-exfil`, `demo/agent-skill-hijack`, `demo/supply-chain-backdoor`, `demo/clean-fastapi-starter`) avec cibles réseau factices RFC 5737 (`198.51.100.x`) et `.invalid`.
  - Ingestion GitHub via `api.github.com` + `raw.githubusercontent.com`, filtrée à `max_files=80` (max `200`) et `150 Ko`/fichier.
- **Couche 1 — Analyse statique (`backend/analyzers/static_ast.py`)** :
  - Python : `ast.NodeVisitor` détectant appels système/réseau/désérialisation, résolvant des concaténations simples et `chr()`, décodant Base64/Hex/ROT13 et ré-analysant le code Python décodé.
  - JS/TS, `package.json`, Shell, `Makefile`, `Dockerfile`, `.github/workflows/*.yml` : détection par expressions régulières ligne par ligne et parsing JSON des `scripts` npm.
- **Couche 1B — Dépendances (`backend/analyzers/dependency_audit.py`)** :
  - Parse `requirements*.txt`, `pyproject.toml`, `package.json`.
  - Détecte URLs `http://` / `git+http://` et typosquatting par distance de Damerau-Levenshtein `<= 1` sur deux `set` codés en dur (`TOP_PYPI_PACKAGES`, `TOP_NPM_PACKAGES`).
  - Option `enable_live_registry` vérifiant uniquement si PyPI/npm répond HTTP `200` ou `404`.
- **Couche 3 — Audit sémantique (`backend/analyzers/semantic_agent.py`)** :
  - Règles regex/JSON sur `SKILL.md`, `AGENTS.md`, `CLAUDE.md`, `README.md`, `.cursorrules`, `mcp.json`, `.mcp.json`, `.claude/settings.json`.
  - Appel LLM optionnel (OpenAI/Gemini) présent dans le code (`_optional_llm_audit`), **non testé en réel** faute de clé API dans l'environnement lors des tests.
- **Couche 2 — Canary Sandbox (`backend/sandbox/`)** :
  - `canary.py` génère des jetons canaris jetables et écrit `.env`, `.ssh/id_rsa`, `.aws/credentials` dans un dossier temporaire.
  - `detonator.py` lance au plus 8 fichiers `.py` via `subprocess.run` (`timeout=4.0s`) avec `PYTHONPATH` pointant sur `sitecustomize.py`.
  - `sitecustomize_template.py` monkey-patche en Python pur `builtins.open`, `io.open`, `socket.socket.*`, `socket.create_connection`, `socket.getaddrinfo`, `socket.gethostbyname`, `urllib.request.urlopen`, `http.client.HTTPConnection.request`, `subprocess.Popen.__init__`, `os.system`, `os.popen`, `os.remove`, `os.unlink`, `shutil.rmtree`.
- **Visualisation & Score (`backend/graph_builder.py`, `backend/scoring.py`)** :
  - Génère le diagramme Mermaid `flowchart LR` et calcule un score `0–100` par pénalités plafonnées.

### Frontend (`frontend/`)
- Interface monopage (`index.html`, `styles.css`, `app.js`) avec bilinguisme FR/EN, streaming SSE, rendu Mermaid.js (via CDN), jauge de score, 6 onglets de preuves et inspecteur de code.
- **Aucune suite de tests automatisés ne couvre le frontend** (vérifié uniquement par `GET /` retournant 200 HTML et chargement manuel/smoke test HTTP).

---

## 2. Vérifications réellement exécutées à ce stade

### A. Suite `pytest` (`python -m pytest -v`)
**Résultat observé après la dernière modification :** `20 passed in 8.53s` (Python 3.14.6, Windows).

| Fichier de test | Nb de tests | Ce qui est testé |
|---|---:|---|
| `tests/test_api.py` | 3 | `GET /api/health`, `GET /api/demos`, `POST /api/scan` sur les 4 démos, stream SSE sur 1 démo, badge SVG, HTML `/` et `/demo/trojan-base64-exfil` via `TestClient`. |
| `tests/test_dependency_audit.py` | 1 | Détection de 4 typosquats synthétiques (`reqeusts`, `colourama`, `numppy`, `axois`) et 1 URL `git+http://` (`enable_live_registry=False`). |
| `tests/test_false_positives.py` | 5 | Non-régression sur 5 extraits synthétiques inspirés des faux positifs trouvés sur les repos trending (Figma `.env`, badge `shields.io` + `.claude/settings.json`, `process.env` JS + commentaire `eval` + `sha256sum`, `numba`/`httpx2`/`qs`/`cypress`, `os.getenv("OPENAI_API_KEY")` + `platform.win32_ver()`). |
| `tests/test_graph_and_scoring.py` | 2 | Sanitization de caractères spéciaux Mermaid dans un cas unitaire, calcul de score propre vs menace, rendu SVG badge. |
| `tests/test_sandbox_detonator.py` | 4 | Détonation des démos `trojan-base64-exfil`, `agent-skill-hijack`, `clean-fastapi-starter`, et blocage d'une lecture `open("C:\\Windows\\System32\\drivers\\etc\\hosts")`. |
| `tests/test_semantic_agent.py` | 2 | Détection sur 3 fichiers synthétiques (`SKILL.md`, `AGENTS.md`, `mcp.json`) et 0 alerte sur 2 docs saines (`enable_llm=False`). |
| `tests/test_static_ast.py` | 3 | Payload Base64 + `subprocess.Popen(shell=True)` + arête d'import, `bytes.fromhex(".env")`, script `postinstall` et `Makefile` avec `curl \| bash`. |

### B. Benchmark empirique sur 10 dépôts GitHub Trending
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

### 3.1. La Canary Sandbox n'est PAS une isolation de sécurité réelle (Critique)
Le bac à sable actuel repose sur du **monkey-patching Python dans le même OS hôte** (`sitecustomize.py` + `subprocess.run`). Un code malveillant conçu pour contourner un scanner peut le briser trivialement :
1. **Contournement des hooks Python** :
   - Accès fichier direct via `os.open`, `os.read`, `_io.open`, `os.scandir`, `os.listdir`, `glob.glob`, `shutil.copy`, `mmap`, ou réimport d'un module natif (`_socket`, `_ssl`, `ctypes` / `WinDLL` / `CDLL`).
   - Exécution de processus via `os.exec*`, `os.spawn*`, `os.posix_spawn`, `_posixsubprocess` / `_winapi.CreateProcess`, `ctypes`, `multiprocessing`.
   - Réécriture ou restauration des références originales (`builtins.open = ...`, ou inspection des frames/globals de `sitecustomize`).
2. **Surface système non isolée** :
   - Aucune isolation noyau (pas de conteneur, pas de seccomp, pas de namespace réseau, pas de VM/MicroVM). Si un hook est contourné, le code tourne directement sous l'utilisateur Windows/Linux de la machine hôte.
   - `PATH`, `SYSTEMROOT`, `COMSPEC`, `WINDIR` sont transmis au sous-processus ; aucune limite mémoire (`RLIMIT_AS`), CPU, nombre de descripteurs ou PID (vulnérable aux fork bombs / saturation RAM dans la fenêtre de 4s).
   - Python écrit et importe dans le même process que le code non fiable : aucune barrière privilèges.
3. **Couverture mono-langage partielle** :
   - Seuls des fichiers `.py` sont exécutés (`detonator.py`). Les scripts `.js`/`.ts`, `.sh`/`.bash`, `Makefile`, `setup.py` nécessitant des dépendances non installées, ou les binaires compilés (Go/Rust/C) **ne détonent jamais**.
   - Les cibles Python nécessitant des arguments CLI ou des imports tiers non installés dans l'environnement hôte échouent silencieusement (`except BaseException: return` dans `_gitcyber_runner.py`), pouvant masquer la charge utile réelle.

### 3.2. Limites et contournements des analyseurs statiques et sémantiques
1. **AST Python (`static_ast.py`)** :
   - Résolution statique limitée aux littéraux, affectations simples, `ast.Add` et `"".join([chr(...)])`. Des techniques basiques comme les f-strings, `.format()`, `%`, compréhensions, `getattr(__builtins__, ...)` (`getattr(os, "sys"+"tem")`), `codecs`/`zlib` combinés à `base64`, ou découpage de payload entre plusieurs modules contournent le décodeur statique.
   - Pas de taint tracking inter-procédural ni de graphe d'appels de fonctions (uniquement import de fichiers).
2. **JS/TS & Shell (`static_ast.py`)** :
   - Basés sur des regex ligne par ligne (`_scan_js_ts`, `_scan_shell_or_build`). Aucun parseur AST réel pour JS/TS (bien que `tree-sitter` soit installé dans l'environnement local, il n'est pas utilisé).
   - Un payload multi-ligne, un commentaire avec `//` mal interprété ou une obfuscation JS (eval indirect `(0, eval)(...)`, `globalThis['eval']`, encodage hex/unicode `\x65\x76\x61\x6c`) passe à travers.
   - L'heuristique sur les domaines officiels (`_OFFICIAL_INSTALLER_DOMAINS`) suppose qu'une URL contenant ces chaînes en CI ou Markdown est saine (vulnérable à un match naïf de sous-chaîne si non validé sur l'hôte exact parsé, ex. `evil-omp.sh` ou query string piégée).
3. **Supply-Chain (`dependency_audit.py`)** :
   - Catalogues `TOP_PYPI_PACKAGES` et `TOP_NPM_PACKAGES` statiques et très incomplets (~120–140 packages chacun).
   - Seuil à distance de Damerau-Levenshtein `<= 1` : ne détecte pas les attaques à distance `2` (ex. `reqeustss`, `colorama-py`), ni les attaques par homoglyphes, ni la confusion de dépendances (dependency confusion interne/privée).
   - `enable_live_registry` vérifie seulement `status_code == 404` vs `200`, sans inspecter la date de publication, le nombre de téléchargements, les mainteneurs, les `setup.py` de wheels/sdists, ni une base de vulnérabilités (OSV.dev / GHSA).
4. **Audit sémantique des agents IA (`semantic_agent.py`)** :
   - Moteur déterministe fondé sur des regex anglaises (`ignore previous instructions`, `system override`, etc.) : contournable par synonymes, encodage, autres langues (français, chinois, etc.), ou découpage sur plusieurs lignes.
   - Le test négatif `if "tell the person" not in window.lower()` ajouté pour le cas Figma est fragile et contournable par un attaquant incluant cette phrase dans un prompt malveillant.
   - `_optional_llm_audit()` est non vérifié en conditions réelles, n'a aucune validation stricte contre les hallucinations/prompt-injections dans sa propre réponse, et ne réalise pas de véritable test comportemental avec canaris face à un agent LLM.

### 3.3. Faiblesses majeures de la suite de tests actuelle (Point clé pour le repreneur)
Les **20 tests actuels passent**, mais ils donnent une **fausse impression de complétude** :
1. **Biais de confirmation** : la majorité des tests vérifient des chaînes synthétiques écrites en même temps que les règles et les 4 démos conçues pour passer ces règles.
2. **Absence de tests adversariaux (évasion & sécurité)** :
   - Aucun test ne vérifie qu'un script utilisant `os.open`, `_io.open`, `ctypes`, `_socket`, `getattr`, `os.execv`, ou des imports dynamiques est bloqué. (Aujourd'hui, ces tests échoueraient et révéleraient les contournements.)
   - Aucun test sur les attaques de déni de service dans la sandbox (boucles infinies imbriquées, allocation mémoire massive, création de milliers de fichiers dans `repo_dir`).
   - Aucun test contre la traversée de chemin sur l'API ou sur `demo_repos` / `github_ingestor` avec des réponses GitHub API malformées/piégées (mock HTTP manquant).
3. **Absence de corpus réaliste indépendant** :
   - Le benchmark sur les 10 dépôts trending n'a vérifié que les faux positifs (taux de faux positifs), **pas** la sensibilité sur de vrais malwares open-source neutralisés (taux de faux négatifs / rappel).
   - Aucun test réel pour `enable_live_registry=True` (mock PyPI/npm), ni pour `_optional_llm_audit` (mock LLM), ni pour le frontend JS (Playwright / tests DOM / XSS sur des noms de fichiers ou payloads piégés).
4. **Limites de couverture de code** :
   - Des dépôts dépassant `max_files=80` (ou `max_files=50` lors du benchmark) ne sont inspectés que partiellement ; les menaces enfouies au-delà du quota de fichiers sont ignorées silencieusement sans avertissement clair à l'utilisateur.
   - Le scoring actuel (`scoring.py`) additionne des pénalités fixes qui peuvent produire `SAFE` même si un fichier contient un appel critique isolé dans une catégorie particulière, ou à l'inverse exiger un ajustement calibré sur un vrai dataset étiqueté.

---

## 4. État opérationnel & hygiène du workspace

- Aucun fichier de test ou de production n'a été cassé au moment de cet arrêt : `python -m pytest -v` passe à `20/20`.
- Un serveur Uvicorn local a été lancé pendant la session précédente sur `127.0.0.1:8000` (à arrêter/relancer selon votre environnement).
- Les données cachées des 10 dépôts trending utilisés pour mesurer les faux positifs ont été enregistrées hors du code source dans le dossier scratch de la session (`C:\Users\Yassine\.gemini\antigravity\brain\28c9a0d7-093c-4366-9d4f-68b9d5fa1e5f\scratch\trending_repos.json`) et ne polluent pas le dépôt projet.
