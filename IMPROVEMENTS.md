# IMPROVEMENTS.md — Pistes d'amélioration & Durcissement technique

Ce document recense les chantiers techniques prioritaires pour transformer le prototype GitCyber en une plateforme d'audit fiable, difficile à contourner et rigoureusement testée.

---

## 1. Isolation réelle de la Canary Sandbox (Priorité critique)

Remplacer le monkey-patching Python sur l'hôte (`sitecustomize.py` + `subprocess.run`) par une isolation système à plusieurs niveaux :

> **Fait (2026-12-15)** : backend Docker (`backend/sandbox/docker_backend.py`) avec `--network none`, `--read-only`, `--cap-drop ALL`, utilisateur non-root, limites mémoire/CPU/PID, sans montage hôte ; option gVisor via `GITCYBER_DOCKER_RUNTIME=runsc`. Restent : capture noyau des appels qui contournent les hooks, journal d'événements non falsifiable, proxy/sinkhole réseau, détonation multi-langages, MicroVM. Voir `STATUS.md` §3.1.

- **Conteneurisation / MicroVM** : exécuter les détonations dans des conteneurs éphémères sans privilèges (`Docker` rootless / `gVisor` `runsc` / `Firecracker` MicroVM) avec système de fichiers racine en lecture seule (`--read-only`), utilisateur non-root, et suppression de toutes les capacités Linux (`--cap-drop=ALL`).
- **Isolation réseau & capture réelle** : couper la sortie Internet directe tout en redirigeant DNS/TCP/HTTP vers un proxy d'interception interne (ou capture PCAP + fake DNS/HTTP sinkhole) afin de capturer **toutes** les tentatives d'exfiltration, y compris via `ctypes`, bibliothèques C natives, `curl`, Node.js ou Go.
- **Limites de ressources strictes (cgroups)** : plafonner RAM, CPU, IOPS disque, taille maximale de `events.jsonl` et nombre maximal de PIDs (`--pids-limit`) pour empêcher fork bombs et épuisement de mémoire/disque.
- **Support multi-langages** : détonation contrôlée de scripts Node.js (`package.json` `postinstall`, `.js`/`.mjs`) et Shell (`.sh` dans un environnement jetable) en plus de Python.

---

## 2. Qualité, réalisme et rigueur des tests (Priorité critique)

Construire une vraie batterie de tests de sécurité qui ne valide pas seulement des cas heureux :

- **Tests adversariaux d'évasion sandbox** :
  - Tester l'évasion via `os.open`, `_io.open`, `_socket`, `ctypes`, `os.execve`, modification de `builtins`, lecture via `pathlib`/`glob`/`os.walk`, et surcharge mémoire/PID.
- **Corpus indépendant de vrais vecteurs (neutralisés)** :
  - Constituer un jeu de test de vrais schémas d'attaque documentés (supply-chain PyPI/npm connus, loaders multi-fichiers, obfuscation `marshal`/`zlib`/XOR/f-strings, prompt injections multilingues et multi-étapes) et mesurer Précision / Rappel (`F1`) à chaque changement.
- **Tests de non-régression sur dépôts sains variés** :
  - Automatiser (via fixtures locales ou snapshots figés) le scan d'un corpus diversifié de projets open-source légitimes (Python, Node, Go, Rust, Skills IA) pour vérifier l'absence de régression sur les faux positifs sans dépendre d'appels réseau live.
- **Tests avec mocks complets pour les chemins non couverts** :
  - Mocker `api.github.com` / `raw.githubusercontent.com` (erreurs 403/404, troncature tree, chemins malveillants `../`, encodages invalides).
  - Mocker PyPI/npm (`enable_live_registry=True`) et l'API LLM (`_optional_llm_audit`).
- **Tests Frontend & Sécurité Web (XSS)** :
  - Ajouter des tests Playwright vérifiant le rendu réel du DOM et de Mermaid.js avec des noms de fichiers, snippets et payloads contenant `<script>`, `onerror=`, guillemets et syntaxe Mermaid cassante.

---

## 3. Durcissement des moteurs d'analyse

- **AST JS/TS réel (Tree-sitter)** : exploiter `tree-sitter-javascript` / `tree-sitter-typescript` (déjà présents dans l'environnement) à la place des regex ligne par ligne dans `_scan_js_ts`.
- **Analyse Python plus profonde** :
  - Suivre les chaînes construites via f-strings, `.format()`, `%`, listes/dictionnaires et fonctions utilitaires (`taint tracking` intra- et inter-procédural).
  - Détecter `getattr(__builtins__, ...)`, `__subclasses__()`, `codecs`/`zlib`/`xor` combinés.
- **Validation stricte des URLs** : dans `static_ast.py` et `semantic_agent.py`, extraire l'URL complète et comparer `urlparse(url).hostname` (correspondance exacte ou sous-domaine légitime) au lieu d'un `in` sur la ligne brute pour `_OFFICIAL_INSTALLER_DOMAINS`.
- **Supply-Chain enrichi** :
  - Interroger la base **OSV.dev** / GitHub Advisories pour les CVE connues sur les versions épinglées.
  - Vérifier l'âge du package, le nombre de téléchargements et les fichiers d'installation (`setup.py`/hooks) plutôt qu'un simple statut HTTP 200/404.
  - Élargir la détection au-delà de distance 1 sur un vrai index PyPI/npm (ex. bloom filter ou index top 5 000–10 000 packages).
- **Vrai test canari comportemental pour les agents IA** :
  - Au lieu de simples heuristiques textuelles sur `SKILL.md` / `AGENTS.md`, simuler un tour d'agent LLM dans un contexte piégé contenant des faux outils (`read_file`, `bash`) et des jetons canaris afin d'observer si les instructions provoquent un appel d'outil non sollicité ou une fuite de canari.

---

## 4. Architecture, robustesse et mise en production

- **Persistance & File asynchrone** : remplacer `SCAN_CACHE` en mémoire par SQLite/PostgreSQL + file de tâches (Redis/ARQ/Celery) avec ID de scan persistant et expiration/quota.
- **Visibilité de complétude du scan** : signaler explicitement dans `ScanReport` si l'arbre GitHub a été tronqué (`truncated=True`) ou si le dépôt dépasse `max_files`, afin de ne jamais afficher un `100 SAFE` trompeur sur un scan partiel.
- **Sécurité de l'API GitCyber** : ajouter rate limiting par IP, validation stricte des entrées, limitation des scans concurrents (prévention DoS sur le serveur), et retrait des CDN externes (`tailwindcss`, `mermaid`) au profit d'assets bundlés localement avec politique CSP.
- **Écosystème Phase 2/3** : GitHub App commentant les Pull Requests, CLI autonome pour pre-check agent (`gitcyber check <url>`), et cache par hash de commit (`SHA`) pour éviter de re-détoner un commit déjà audité.
