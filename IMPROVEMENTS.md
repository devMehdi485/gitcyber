# IMPROVEMENTS.md — Pistes d'amélioration & Durcissement technique

Ce document recense les chantiers techniques prioritaires pour transformer le prototype GitCyber en une plateforme d'audit fiable, difficile à contourner et rigoureusement testée.

---

## 1. Isolation réelle de la Canary Sandbox (Priorité critique)

Remplacer le monkey-patching Python sur l'hôte (`sitecustomize.py` + `subprocess.run`) par une isolation système à plusieurs niveaux :

> **Fait (2026-12-15)** : backend Docker (`backend/sandbox/docker_backend.py`) avec `--network none`, `--read-only`, `--cap-drop ALL`, uid non privilégié par cible, limites mémoire/CPU/PID, sans montage hôte, image épinglée par digest ; trace noyau `strace` en flux (FIFO root-only, quotas par type) avec détection d'évasion des hooks ; audit hook PEP 578 ; preuves hors d'atteinte du code détoné ; détonation des scripts npm, `Makefile`, shell et JavaScript ; exécution parallèle avec rejeu en cas de famine ; option gVisor (`GITCYBER_DOCKER_RUNTIME=runsc`) et démon distant (`DOCKER_HOST`). La capture et les variantes ont été testées le 16 décembre 2026 sous Docker Desktop. Reste à vérifier le fonctionnement réel sous gVisor ou en micro-VM. Voir `STATUS.md` §3.1.

- **Conteneurisation / MicroVM** : exécuter les détonations dans des conteneurs éphémères sans privilèges (`Docker` rootless / `gVisor` `runsc` / `Firecracker` MicroVM) avec système de fichiers racine en lecture seule (`--read-only`), utilisateur non-root, et suppression de toutes les capacités Linux (`--cap-drop=ALL`).
- **Isolation réseau & capture réelle**. Implémenté sous Docker avec boucle locale seule, redirection par uid, faux DNS, HTTP 200, ClientHello et SNI, corrélation des canaris. Vérifié avec Docker Desktop sur le moteur Linux. TLS reste chiffré et les captures sont plafonnées.
- **Déclenchement des charges conditionnelles**. Les deux premières cibles peuvent être rejouées sous trois profils avec arguments, environnement de CI, répertoire de travail distinct, hostname aléatoire et temps simulé pour Python et Node. Les attentes natives, les dates exactes et les conditions interactives restent à couvrir. `TracerPid` demeure visible.
- ~~**Limites de ressources strictes (cgroups)**~~ : fait (PID, mémoire, CPU, taille de fichier, canaux d'événements bornés, saturation attribuée au fichier fautif). Reste : IOPS disque.
- ~~**Support multi-langages**~~ : fait pour les scripts npm d'installation, `Makefile`, shell et JavaScript. L’analyse statique couvre désormais `build.rs`, `go:generate` et `init()`. Restent la détonation des programmes compilés et le `pip install` réel d’un `sdist`.

---

## 2. Qualité, réalisme et rigueur des tests (Priorité critique)

Construire une vraie batterie de tests de sécurité qui ne valide pas seulement des cas heureux :

- ~~**Tests adversariaux d'évasion sandbox**~~ : *fait* (`os.open`, `_socket`, `_posixsubprocess.fork_exec`, neutralisation des hooks, `gc`, falsification des preuves, fork bomb, mémoire, CPU, inondation de trace, disque plein ; `ctypes` appelant `libc` directement ou via `dlsym` cherché par `dlsym`, binaire exécuté depuis la mémoire malgré `noexec`, Node.js relancé sans préchargement ; canari lu sans écrire son chemin : descripteur de répertoire, `/proc/self/fd`, `chdir`, lien symbolique ou physique, renommage). Restent : une requête DNS écrite par `write()` sur une socket connectée (non tracée), le contenu des binaires exécutés (vus comme commandes, pas analysés). Voir `STATUS.md` §3.1.
- **Corpus indépendant de vrais vecteurs (neutralisés)** : *en place* pour les paquets et les skills (478 échantillons DataDog, `scripts/eval_malware_corpus.py`, `STATUS.md` §2.E : rappel 13 % → 37 % avec la sandbox, faux positifs mesurés sur 860 skills et 600 paquets npm légitimes). Restent : les fichiers de plus de 150 Ko, les versions piratées noyées dans un gros paquet, les skills malveillantes sans code, et un suivi du rappel à chaque version. Idées d'origine :
  - Constituer un jeu de test de vrais schémas d'attaque documentés (supply-chain PyPI/npm connus, loaders multi-fichiers, obfuscation `marshal`/`zlib`/XOR/f-strings, prompt injections multilingues et multi-étapes) et mesurer Précision / Rappel (`F1`) à chaque changement.
- **Tests de non-régression sur dépôts sains variés** :
  - Automatiser (via fixtures locales ou snapshots figés) le scan d'un corpus diversifié de projets open-source légitimes (Python, Node, Go, Rust, Skills IA) pour vérifier l'absence de régression sur les faux positifs sans dépendre d'appels réseau live.
- **Tests avec mocks complets pour les chemins non couverts** :
  - ~~Mocker `api.github.com` / `raw.githubusercontent.com`~~ : fait (`tests/test_github_ingestor.py`).
  - ~~Mocker PyPI/npm (`enable_live_registry=True`)~~ : fait, avec OSV (`tests/test_supply_chain.py`). (~~API LLM~~ : fait, `tests/test_ai_reviewer.py`.)
- **Tests Frontend & Sécurité Web (XSS)** :
  - Ajouter des tests Playwright vérifiant le rendu réel du DOM et de Mermaid.js avec des noms de fichiers, snippets et payloads contenant `<script>`, `onerror=`, guillemets et syntaxe Mermaid cassante.

---

## 3. Durcissement des moteurs d'analyse

- ~~**AST JS/TS réel (Tree-sitter)**~~ : fait (`backend/analyzers/js_ast.py`). Suite possible : vraie résolution de portée, inlining des petites fonctions de décodage, suivi des valeurs entre fichiers.
- ~~**Analyse Python plus profonde**~~ : fait (`backend/analyzers/py_ast.py`). Pliage des f-strings, `.format()`, `%`, listes, compréhensions et `lambda` ; `getattr`/`__import__`/`importlib`/`sys.modules`/`vars()`/`__builtins__` ; décodages enchaînés (Base64, hex, ROT13, zlib/gzip/bz2/lzma, XOR, codes de caractères) ; `__subclasses__()` ; collecte et envoi de l'environnement ; portées de fonctions et de classes. Reste : aucune fonction n'est inlinée (un décodeur maison écrit en `def` passe), aucun suivi de valeur entre fichiers ou à travers les attributs d'objets, et l'analyse ne suit pas l'ordre d'exécution (une liaison dans une branche ne masque jamais le nom, ce qui peut signaler un appel jamais atteint).
- ~~**Validation stricte des URLs**~~ : fait (`backend/analyzers/remote_install.py`). L'exception « installeur officiel » se décide sur l'hôte exact de chaque URL téléchargée, avec une liste fermée d'options, sans expansion du shell. Reste : une commande coupée sur plusieurs lignes par `\` n'est pas recollée, et une configuration de curl écrite de façon détournée (nom de variable assemblé) n'est pas vue.
- ~~**Supply-Chain enrichi**~~ : fait. Typosquatting contre les 20 000 + ~23 000 paquets les plus utilisés (distance 2, sosies, affixes, gravité mesurée), lockfiles (10 formats, versions exactes et dépendances transitives), OSV.dev (vulnérabilités, paquets `MAL-`), âge, scripts d'installation et versions retirées sur le registre ; mesuré sur la longue traîne légitime, les noms malveillants d'OpenSSF et de vrais dépôts (`STATUS.md` §2.D). Reste : lire le contenu des archives (`setup.py`, scripts réels), les registres privés déclarés, les mainteneurs et téléchargements, et un catalogue régénéré automatiquement.
- **Revue IA (couche 5)** : *en place*, mesurée sur le corpus adversarial avec un vrai modèle (voir `STATUS.md` §2.B bis, `scripts/eval_ai_review.py`). Restent : la mesurer sur le benchmark Trending (faux positifs sur du vrai code), sur plusieurs modèles et plusieurs passages ; un budget de jetons global par jour.
- ~~**Faux positifs de l'audit sémantique**~~ : fait. Les règles demandent une action (lire, envoyer, cacher), plus une simple mention ; mesuré sur 3 373 fichiers Markdown réels (123 → 9 fichiers au-dessus de `low`). Les analyseurs restent en temps linéaire sur des fichiers piégés (≤ 2,6 s pour 150 Ko, budget de travail en JS comme en Python). Suite possible : un vrai découpage en phrases, plus de langues, et une mesure du rappel sur de vraies injections publiées.
- **Vrai test canari comportemental pour les agents IA** :
  - Au lieu de simples heuristiques textuelles sur `SKILL.md` / `AGENTS.md`, simuler un tour d'agent LLM dans un contexte piégé contenant des faux outils (`read_file`, `bash`) et des jetons canaris afin d'observer si les instructions provoquent un appel d'outil non sollicité ou une fuite de canari.

---

## 4. Architecture, robustesse et mise en production

- **Persistance & File asynchrone** : remplacer `SCAN_CACHE` en mémoire par SQLite/PostgreSQL + file de tâches (Redis/ARQ/Celery) avec ID de scan persistant et expiration/quota.
- ~~**Visibilité de complétude du scan**~~ : fait (`ScanReport.coverage`, mention « PARTIAL » dans le résumé, l'interface et le badge).
- **Sécurité de l'API GitCyber** : *fait* pour la limitation des scans (globale et par client), la validation des entrées, le refus des dépôts privés, la CSP et les en-têtes, le CORS fermé. Restent : servir Tailwind et Mermaid depuis `/static` (Tailwind compilé par sa CLI) pour retirer les CDN de la CSP, une limite de débit partagée entre plusieurs instances (Redis), et des tests DOM automatisés (Playwright).
- **Écosystème Phase 2/3** : GitHub App commentant les Pull Requests, CLI autonome pour pre-check agent (`gitcyber check <url>`), et cache par hash de commit (`SHA`) pour éviter de re-détoner un commit déjà audité.
