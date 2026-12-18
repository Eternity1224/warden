# WARDEN

**Web Application Recon & Detection Engine**

WARDEN est un outil en ligne de commande, écrit en Python, qui automatise la reconnaissance d'une application web et la détection de mauvaises configurations. Un moteur central (le *core*) gère tout : périmètre autorisé, requêtes réseau, ordonnancement, état partagé, rapports. Les modules de détection sont des *plugins* que l'on ajoute simplement en déposant un fichier.

À la fin d'un scan, WARDEN produit un rapport détaillé en **HTML**, **Markdown**, **JSON** ou **SARIF**.

> **Usage autorisé uniquement.** N'utilise WARDEN que sur des systèmes qui t'appartiennent ou pour lesquels tu as une autorisation écrite explicite (programme de bug bounty, mission de pentest, laboratoire personnel comme DVWA ou Juice Shop). Scanner un système sans autorisation est illégal dans la plupart des pays.

---

## Table des matières

1. [Pourquoi ce projet existe](#1-pourquoi-ce-projet-existe)
2. [Ce que WARDEN fait, et ne fait pas](#2-ce-que-warden-fait-et-ne-fait-pas)
3. [Démarrage rapide](#3-démarrage-rapide)
4. [Utilisation](#4-utilisation)
5. [Architecture](#5-architecture)
6. [Arborescence du projet](#6-arborescence-du-projet)
7. [Le core en détail](#7-le-core-en-détail)
8. [Le pipeline en phases](#8-le-pipeline-en-phases)
9. [Les plugins](#9-les-plugins)
10. [Écrire un plugin](#10-écrire-un-plugin)
11. [Modèle de données](#11-modèle-de-données)
12. [Les rapports](#12-les-rapports)
13. [Garde-fous et sécurité](#13-garde-fous-et-sécurité)
14. [Tests](#14-tests)
15. [Dépannage](#15-dépannage)
16. [Conventions de code](#16-conventions-de-code)
17. [État d'avancement et feuille de route](#17-état-davancement-et-feuille-de-route)
18. [Limites connues](#18-limites-connues)
19. [Glossaire](#19-glossaire)

---

## 1. Pourquoi ce projet existe

### Le problème

Auditer une application web oblige à répéter les mêmes étapes : identifier les technologies, parcourir le site pour trouver pages, formulaires et paramètres, vérifier les en-têtes de sécurité, la configuration CORS, les cookies, chercher des fichiers exposés. Aujourd'hui ces étapes sont éclatées entre de nombreux outils. Le travail manuel consiste à les enchaîner, recopier les résultats de l'un vers l'autre, dédupliquer, puis rédiger le rapport à la main.

### La réponse de WARDEN

1. **Automatiser la reconnaissance** : un seul point d'entrée qui enchaîne des phases dans le bon ordre. Chaque phase alimente la suivante.
2. **Centraliser dans un core** : le moteur gère périmètre, réseau, concurrence et rapport. Un plugin se concentre sur une seule chose.
3. **Produire un rapport exploitable** : résumé, cartographie, preuves, recommandations, plus un export JSON pour d'autres outils.
4. **Rester sûr par construction** : le périmètre est vérifié avant chaque requête et chaque redirection, rien n'est autorisé par défaut.

### Pourquoi ne pas simplement utiliser Burp, ZAP ou Nuclei

WARDEN ne cherche pas à les remplacer. C'est aussi un projet d'apprentissage : le code est volontairement organisé pour être lu, compris et étendu. À terme, des plugins pourront orchestrer ces outils plutôt que de refaire leur travail.

---

## 2. Ce que WARDEN fait, et ne fait pas

### Ce qu'il fait aujourd'hui

- Mode **interactif** dessiné dans le terminal : saisie de l'URL validée, choix du mode, choix des plugins, récapitulatif, confirmation d'autorisation.
- Mode **direct** en ligne de commande pour les scripts.
- **Neuf plugins** : identification des technologies, en-têtes de sécurité, CORS, cookies, méthodes HTTP, fichiers exposés, crawl, formulaires, routes et secrets JavaScript.
- **Quatre formats de rapport**, regénérables depuis un rapport JSON sans refaire de scan.
- **Disjoncteur réseau** : si la cible cesse de répondre, le scan s'arrête vite au lieu d'attendre des minutes, et le rapport l'indique.

### Ce qu'il ne fait pas

- **Il n'exploite pas les failles.** WARDEN détecte et documente, il ne vole pas de données et ne prend pas le contrôle d'un système.
- **Il n'envoie jamais de vrais `PUT` ou `DELETE`.** Il lit seulement ce que le serveur annonce.
- Il ne fait pas de déni de service ni de force brute.
- Il n'exécute pas de JavaScript (pas de navigateur intégré).
- Il ne remplace pas un audit manuel.

Les plugins d'injection (SQLi, XSS...) sont prévus mais **pas encore écrits**. Voir la [feuille de route](#17-état-davancement-et-feuille-de-route).

---

## 3. Démarrage rapide

Prérequis : Python 3.10 ou plus.

```bash
git clone <url-du-depot> warden
cd warden
python3 -m venv .venv
source .venv/bin/activate
pip install -e .
```

Avec les outils de développement (tests, linter) :

```bash
pip install -e ".[dev]"
```

Vérifier l'installation :

```bash
warden --version
warden plugins
```

Lancer le mode interactif :

```bash
warden
```

Un scan direct, doux pour la cible :

```bash
warden scan example.com --mode config-only --rate 2 -f html,md,json --yes
```

Les rapports sont écrits dans `output/`.

### Dépendances

| Paquet | Usage |
|---|---|
| `typer` | Ligne de commande |
| `rich` | Interface terminal |
| `questionary` | Menus et cases à cocher |
| `httpx` | Requêtes HTTP asynchrones |
| `pydantic` | Modèles et validation |
| `pyyaml` | Configuration et signatures |
| `jinja2` | Template du rapport HTML |
| `dnspython` | Requêtes DNS (prévu pour les plugins DNS) |
| `selectolax` | Installé, non utilisé pour l'instant (le parsing HTML utilise `html.parser`) |
| `pytest`, `pytest-asyncio`, `ruff` | Développement |

L'installation complète pèse environ 15 Mo sans les outils de développement. Pour réduire la consommation de données : `pip install -e .` plutôt que `".[dev]"`, et ne pas utiliser `--no-cache-dir`.

---

## 4. Utilisation

### Commandes

| Commande | Rôle |
|---|---|
| `warden` | Lance le mode interactif |
| `warden interactive` | Idem |
| `warden scan <cible> [options]` | Scan direct |
| `warden plugins` | Liste les plugins chargés |
| `warden report <rapport.json> [options]` | Reconvertit un rapport JSON dans d'autres formats |
| `warden --version` | Affiche la version |
| `python -m warden` | Équivalent de `warden` |

### Options de `warden scan`

| Option | Défaut | Rôle |
|---|---|---|
| `--mode`, `-m` | `full` | `full`, `passive`, `config-only`, `custom` |
| `--scope` | cible seule | Fichier de périmètre |
| `--plugins`, `-p` | selon le mode | Plugins séparés par des virgules |
| `--intrusive` / `--no-intrusive` | non | Active les plugins intrusifs |
| `--rate` | `10` | Requêtes par seconde (maximum) |
| `--timeout` | `10` | Timeout par requête, en secondes |
| `--concurrency` | `10` | Requêtes simultanées |
| `--proxy` | aucun | Proxy HTTP (par exemple Burp sur `http://127.0.0.1:8080`) |
| `--format`, `-f` | `html,json` | `html`, `md`, `json`, `sarif` |
| `--output`, `-o` | `output` | Dossier de sortie |
| `--insecure` | non | Ne vérifie pas le certificat TLS |
| `--include-subdomains` | non | Étend le périmètre aux sous-domaines |
| `--yes`, `-y` | non | Confirme disposer de l'autorisation |

Sans `--yes`, WARDEN demande une confirmation d'autorisation avant de lancer le scan. Le code de sortie est `2` en cas d'erreur de configuration, de cible hors périmètre ou de plugin inconnu.

### Modes

| Mode | Phases | Usage |
|---|---|---|
| `full` | recon, crawl, config, vuln | Reconnaissance complète |
| `passive` | recon | Une seule requête, aucune charge de test |
| `config-only` | config | CORS, en-têtes, cookies, méthodes HTTP, fichiers exposés |
| `custom` | au choix | Sélection manuelle des plugins |

Les plugins marqués intrusifs ne tournent que si l'utilisateur les a explicitement choisis ou a passé `--intrusive`. Aucun plugin intrusif n'existe pour l'instant.

### Exemples

```bash
warden scan example.com --mode passive
warden scan example.com --plugins cors,cookies --rate 2 --yes
warden scan example.com --mode full --rate 3 -f html,md,json,sarif --yes
warden scan 127.0.0.1:8000 --mode config-only --yes
warden report output/warden_example.com_20261214_075035.json -f md,sarif
```

### Fichier de périmètre

Un élément par ligne : domaine, `*.domaine`, adresse IP ou réseau CIDR. Le préfixe `!` exclut, `#` commence un commentaire. Une exclusion l'emporte toujours sur une autorisation.

```
# périmètre autorisé
example.com
*.example.org
192.168.1.0/24
!admin.example.com
```

```bash
warden scan example.com --scope scope.txt --include-subdomains
```

### Le mode interactif

```
1. Bannière
2. Cible    : saisie de l'URL, validation en 4 niveaux
              (syntaxe, DNS, joignabilité HTTP, certificat TLS)
              erreur : message clair puis nouvelle saisie
3. Mode     : full / passif / config seule / personnalisé
4. Plugins  : cases à cocher groupées par phase
              intrusifs décochés, avertissement si on en coche un
5. Formats  : html / md / json / sarif
6. Options avancées (facultatif) : débit, timeout, concurrence, proxy, dossier
7. Récapitulatif + confirmation d'autorisation
8. Progression en direct : phase, plugins, findings
9. Résultat + chemin des rapports générés
```

Ctrl+C à n'importe quel moment annule proprement, sans trace d'erreur.

---

## 5. Architecture

```
              ┌──────────────────────────────────┐
              │      CLI  /  mode interactif     │
              │ collecte les choix, construit un │
              │            ScanConfig            │
              └────────────────┬─────────────────┘
                               │
              ┌────────────────▼─────────────────┐
              │              ENGINE              │
              │   scope → contexte → pipeline    │
              └────────────────┬─────────────────┘
                               │
        ┌──────────────────────┼──────────────────────┐
        │                      │                      │
┌───────▼───────┐    ┌─────────▼─────────┐   ┌────────▼────────┐
│   Scheduler   │    │      Context      │   │ Plugin registry │
│ timeout,      │    │  état partagé du  │   │ loader,         │
│ isolation     │    │       scan        │   │ resolver        │
└───────┬───────┘    └─────────┬─────────┘   └────────┬────────┘
        │                      │                      │
        └──────────┬───────────┴───────────┬──────────┘
                   │                       │
          ┌────────▼────────┐     ┌────────▼────────┐
          │   HTTP client   │◄────│     Plugins     │
          │ scope, débit,   │     │ recon · crawl · │
          │ disjoncteur     │     │ config · vuln   │
          └────────┬────────┘     └─────────────────┘
                   │
                Internet

  ScanResult ──► builder ──► JSON ─┬─► HTML
                                   ├─► Markdown
                                   └─► SARIF
```

### Principes de conception

1. **Le core ne connaît pas les plugins.** Il charge, ordonne et exécute des objets qui respectent une interface.
2. **Les plugins ne font jamais leurs propres requêtes.** Ils passent par `ctx.http`, ce qui garantit scope, débit et disjoncteur.
3. **Le contexte est la mémoire partagée.** Un plugin y écrit ses découvertes, un autre les lit.
4. **L'interface est séparée du moteur.** Le moteur n'importe rien de `ui/` : il émet des événements, l'interface les affiche. Il est donc utilisable depuis un script ou une API.
5. **Refus par défaut.** Scope vide : rien d'autorisé. Plugin intrusif : désactivé.
6. **Une preuve pour chaque finding**, avec un niveau de confiance honnête.
7. **Un seul objet résultat**, lu par tous les exporteurs.
8. **Ne jamais confondre « rien trouvé » et « rien pu tester »** : un plugin qui échoue est signalé comme tel dans le rapport.

### Cycle d'un scan

1. `ScanConfig` construit (par le mode interactif ou la CLI) puis validé.
2. Le moteur résout la cible, construit le périmètre et vérifie que la cible en fait partie.
3. Le client HTTP et le contexte sont créés. L'URL de la cible devient l'endpoint de départ.
4. Le résolveur organise les plugins en lots (par phase, puis par dépendances).
5. Pour chaque lot : les prérequis sont vérifiés, les plugins s'exécutent en parallèle, les findings sont ajoutés au contexte (dédupliqués).
6. Le moteur construit un `ScanResult`.
7. Le rapport est généré dans les formats demandés.

---

## 6. Arborescence du projet

Légende : ✅ implémenté, ⬜ prévu mais pas encore écrit (fichier vide ou absent).

```
warden/
├── pyproject.toml                      ✅ dépendances, commande `warden`
├── README.md                           ✅ ce fichier
├── config/                             ⬜ profils YAML (prévus)
├── output/                             rapports générés
├── src/warden/
│   ├── __init__.py                     ✅ version uniquement
│   ├── __main__.py                     ✅ python -m warden
│   ├── cli.py                          ✅ scan, plugins, report, interactive
│   ├── core/
│   │   ├── exceptions.py               ✅ hiérarchie d'erreurs
│   │   ├── settings.py                 ✅ ScanConfig, modes
│   │   ├── scope.py                    ✅ périmètre autorisé
│   │   ├── context.py                  ✅ état partagé
│   │   ├── events.py                   ✅ bus d'événements
│   │   ├── scheduler.py                ✅ exécution d'un lot de plugins
│   │   ├── pipeline.py                 ✅ enchaînement des lots
│   │   ├── engine.py                   ✅ chef d'orchestre
│   │   ├── result.py                   ✅ ScanResult
│   │   ├── http/
│   │   │   ├── rate_limiter.py         ✅ token bucket
│   │   │   ├── client.py               ✅ client unique, disjoncteur
│   │   │   ├── baseline.py             ⬜ réponses de référence (étape 9)
│   │   │   └── session.py              ⬜ authentification
│   │   ├── plugins/
│   │   │   ├── base.py                 ✅ classe Plugin
│   │   │   ├── registry.py             ✅ catalogue
│   │   │   ├── loader.py               ✅ découverte, plugins externes
│   │   │   ├── resolver.py             ✅ ordre d'exécution
│   │   │   └── declarative.py          ⬜ plugins YAML
│   │   ├── models/                     ✅ severity, param, endpoint, target, finding
│   │   └── storage/                    ⬜ SQLite, reprise de scan
│   ├── ui/
│   │   ├── interactive.py              ✅ orchestration du mode interactif
│   │   ├── scan_runner.py              ✅ scan avec progression et rapports
│   │   ├── banner.py, theme.py         ✅
│   │   ├── prompts.py, validators.py   ✅
│   │   ├── screens/                    ✅ target, mode, plugins, options,
│   │   │                                  summary, progress, result
│   │   └── widgets/                    ✅ panels, tables
│   ├── plugins/
│   │   ├── recon/
│   │   │   ├── tech_detect.py          ✅ (version simple, voir feuille de route)
│   │   │   ├── dns_info.py             ⬜
│   │   │   └── subdomains.py           ⬜
│   │   ├── crawl/
│   │   │   ├── crawler.py              ✅
│   │   │   ├── forms_params.py         ✅
│   │   │   └── js_endpoints.py         ✅
│   │   ├── config/
│   │   │   ├── security_headers.py     ✅
│   │   │   ├── cors.py                 ✅
│   │   │   ├── cookies.py              ✅
│   │   │   ├── http_methods.py         ✅
│   │   │   ├── exposed_files.py        ✅
│   │   │   └── tls.py                  ⬜
│   │   ├── vuln/                       ⬜ sqli, xss, ssti, open_redirect,
│   │   │                                  command_injection
│   │   └── templates/                  ⬜ plugins déclaratifs
│   ├── payloads/
│   │   └── sensitive_paths.txt         ✅ chemins sensibles génériques
│   ├── report/
│   │   ├── builder.py                  ✅ ScanResult vers dictionnaire
│   │   ├── writer.py                   ✅ écriture atomique, relecture JSON
│   │   ├── exporters/                  ✅ json, markdown, html, sarif
│   │   └── templates/                  ✅ report.html.j2, style.css, script.js
│   └── utils/
│       ├── url_tools.py                ✅ normalisation, validation d'URL
│       ├── html_tools.py               ✅ parseur HTML (liens, formulaires)
│       ├── fs.py                       ✅ écriture atomique
│       └── logger.py, text_diff.py     ⬜
└── tests/
    ├── live_check.py                   ✅ étapes 1 à 6, local et cible réelle
    ├── report_check.py                 ✅ étape 7 (rapports)
    ├── crawl_check.py                  ✅ étape 8 (crawl)
    └── fixtures/vulnerable_server.py   ✅ serveur de laboratoire local
```

---

## 7. Le core en détail

### 7.1 `core/exceptions.py`

Racine commune `WardenError`.

| Exception | Usage |
|---|---|
| `ConfigError` | Configuration ou règle de scope invalide |
| `InvalidTargetError` | URL invalide |
| `ScopeViolationError` | Requête vers une cible hors périmètre |
| `HttpClientError` | Échec réseau, trop de redirections, disjoncteur ouvert |
| `PluginError`, `PluginLoadError`, `DependencyCycleError` | Problèmes de plugins |
| `ReportError` | Rapport invalide ou impossible à écrire |
| `StorageError` | Réservée à la persistance (prévue) |

### 7.2 `core/scope.py`

Le gardien du périmètre.

- Règles : domaine exact, `*.domaine`, IP, réseau CIDR.
- `include_subdomains` : `example.com` couvre alors `app.example.com`.
- Exclusions prioritaires (`!admin.example.com` dans un fichier).
- **Refus par défaut** : aucune règle signifie aucune cible autorisée.
- Seuls `http` et `https` sont acceptés.
- Protection contre les domaines trompeurs : `notexample.com` et `example.com.evil.com` ne correspondent pas à `example.com`.
- `is_allowed()` répond oui ou non, `ensure()` lève `ScopeViolationError`.

### 7.3 `core/http/client.py`

Le client HTTP unique (`httpx.AsyncClient`). C'est la seule porte vers le réseau.

| Fonction | Détail |
|---|---|
| Scope | Vérifié avant l'envoi. Une cible hors scope lève `ScopeViolationError` sans envoyer de paquet |
| Redirections | Gérées à la main, chaque saut est contrôlé. Une redirection vers un hôte hors scope n'est pas suivie : la réponse de redirection est renvoyée telle quelle |
| Débit | Token bucket global, partagé entre toutes les tâches |
| Concurrence | Sémaphore |
| Retries | Attente exponentielle sur erreur réseau ou timeout |
| Disjoncteur | Après 6 échecs réseau consécutifs, pause de 15 s pendant laquelle les requêtes échouent immédiatement |
| Proxy, TLS, en-têtes | Configurables |
| Compteurs | `request_count`, `blocked_count`, `network_errors` |

Méthodes sur redirection : un `303`, ou un `301`/`302` après un `POST`, bascule en `GET` et retire le corps. Les `307` et `308` conservent méthode et corps.

### 7.4 `core/context.py`

La mémoire partagée du scan.

| Contenu | Description |
|---|---|
| `target`, `scope`, `http` | Cible, périmètre, client |
| `endpoints` | Dédupliqués par `méthode + URL sans query`, paramètres fusionnés |
| `technologies` | Nom vers version |
| `subdomains` | Sous-domaines découverts |
| `findings` | Dédupliqués par empreinte, version la plus sévère conservée |
| `data` | Espace libre entre plugins (`pages`, `scripts`, `crawl_stats`...) |
| `executed`, `skipped` | Plugins exécutés, plugins ignorés avec la raison |

`provides(requirement)` indique si un prérequis de plugin est satisfait : `endpoints`, `params`, `technologies`, `subdomains`, `tech:wordpress`, ou toute clé de `data` (par exemple `pages`).

### 7.5 `core/plugins/`

| Fichier | Rôle |
|---|---|
| `base.py` | Classe abstraite `Plugin`, validation du nom et de la phase |
| `registry.py` | Catalogue : sélection par nom, par phase, filtrage des intrusifs, détection des doublons |
| `loader.py` | Découverte automatique dans `plugins/` et dans des dossiers externes. Un plugin cassé est listé dans `report.errors` sans bloquer les autres |
| `resolver.py` | Tri par phase puis par dépendances (`after`), en lots. Détecte les cycles |

### 7.6 `core/scheduler.py`, `pipeline.py`, `engine.py`

- **Scheduler** : exécute un lot de plugins en parallèle (4 à la fois). Chaque plugin a un timeout de 300 s. Un plugin qui plante est marqué `failed`, un qui dépasse le temps `timeout`, un dont les prérequis manquent `skipped` avec une raison lisible (« aucun paramètre découvert »).
- **Pipeline** : enchaîne les lots dans l'ordre. Les prérequis sont évalués au début de chaque lot, donc après que les phases précédentes ont rempli le contexte.
- **Engine** : valide la configuration, construit client et contexte, lance le pipeline, produit le `ScanResult`. `run_scan_async` est utilisable depuis un script.

### 7.7 `core/events.py`

Bus d'événements : `scan_started`, `phase_started`, `plugin_started`, `plugin_finished`, `plugin_skipped`, `plugin_failed`, `finding`, `scan_finished`. Un abonné qui plante n'arrête jamais le scan.

Exemple d'usage sans interface :

```python
import asyncio
from warden.core.engine import run_scan_async
from warden.core.events import ANY, EventBus
from warden.core.settings import ScanConfig

bus = EventBus()
bus.subscribe(ANY, lambda event, payload: print(event))
config = ScanConfig(target="https://example.com", plugins=["security_headers"])
result = asyncio.run(run_scan_async(config, bus=bus))
print(len(result.findings))
```

---

## 8. Le pipeline en phases

| # | Phase | Objectif | Écrit dans le contexte |
|---|---|---|---|
| 1 | `recon` | Technologies, DNS, sous-domaines | `technologies`, `subdomains` |
| 2 | `crawl` | Pages, formulaires, scripts, paramètres | `endpoints`, `data["pages"]`, `data["scripts"]` |
| 3 | `config` | En-têtes, CORS, cookies, méthodes, fichiers exposés | `findings` |
| 4 | `vuln` | Injections sur les paramètres découverts (prévu) | `findings` |
| 5 | rapport | Agrégation et export | fichiers |

Les phases sont toujours exécutées dans cet ordre. Au sein d'une phase, les plugins sans dépendance tournent en parallèle, et `after` impose un ordre entre deux plugins de la même phase (par exemple `exposed_files` s'exécute après les autres plugins de configuration pour que sa rafale de requêtes ne les perturbe pas).

Exemple : `forms_params` exige `pages`. Si le crawler n'a trouvé aucune page HTML, `forms_params` est **ignoré** avec la raison « aucune page HTML analysée », au lieu de renvoyer un faux « 0 finding ».

---

## 9. Les plugins

Neuf plugins, tous non intrusifs.

### Recon

| Plugin | Rôle |
|---|---|
| `tech_detect` | Lit les en-têtes `Server`, `X-Powered-By`, `X-AspNet-Version`, `X-Generator` et la balise `<meta name="generator">`. Alimente `ctx.technologies`. Une version exposée produit un finding de sévérité faible |

### Crawl

| Plugin | Rôle |
|---|---|
| `crawler` | Parcourt le site (liens, `robots.txt`, `sitemap.xml`). Limites : 60 pages, profondeur 3, 1000 endpoints. Requêtes `GET` uniquement. Détecte les listages de répertoire et les erreurs techniques affichées (PHP, Python, Java, ASP.NET, SQL) |
| `forms_params` | Extrait les formulaires et leurs champs. Signale : mot de passe envoyé en HTTP clair, mot de passe en `GET`, identifiants envoyés vers un autre domaine, formulaire `POST` sans jeton anti-CSRF apparent, point d'envoi de fichiers |
| `js_endpoints` | Extrait les routes d'API des fichiers JavaScript (`fetch`, `axios`, `XMLHttpRequest`, chemins littéraux). Détecte les secrets exposés (clés AWS, clés privées, jetons Slack et GitHub, clés Stripe, clés Google) **masqués dans le rapport**, et les source maps accessibles |

Garde-fous du crawler : les liens contenant `logout`, `delete`, `remove`, `unsubscribe`, `destroy`, `revoke` sont enregistrés mais jamais ouverts. Deux URL qui ne diffèrent que par la valeur d'un paramètre (`?id=1`, `?id=2`) comptent pour une seule page.

### Config

| Plugin | Rôle |
|---|---|
| `security_headers` | CSP, HSTS (en HTTPS), X-Content-Type-Options, X-Frame-Options (ou `frame-ancestors`), Referrer-Policy, Permissions-Policy. Vérifie la **présence** des en-têtes, pas la qualité de leur contenu |
| `cors` | Origine arbitraire réfléchie, origine `null`, contournements de validation par préfixe et suffixe, rétrogradation HTTPS vers HTTP. La gravité monte si `Allow-Credentials: true`. Maximum 8 URL testées |
| `cookies` | Attributs `Secure`, `HttpOnly`, `SameSite`. Les valeurs de cookies sont masquées. Les cookies à nom de session sont plus sévèrement notés |
| `http_methods` | Lit `Allow` (PUT, DELETE, CONNECT annoncés : confiance « à vérifier », jamais testés activement). Teste `TRACE`, sans effet de bord |
| `exposed_files` | Environ 25 chemins à signature (`.git/HEAD`, `.env`, dumps SQL, `phpinfo.php`, Actuator...) plus des chemins génériques (interfaces d'administration). Un fichier n'est signalé que si son contenu correspond à la signature. Anti-faux-404 : une page aléatoire inexistante sert de référence. Les secrets ne sont jamais recopiés dans le rapport. Échoue explicitement si la moitié des requêtes échouent |

### À écrire

`dns_info`, `subdomains`, `tls`, ainsi que les plugins de détection de vulnérabilités. Voir la [feuille de route](#17-état-davancement-et-feuille-de-route).

---

## 10. Écrire un plugin

Dépose un fichier dans `src/warden/plugins/<phase>/`. Il est découvert automatiquement. Des plugins externes peuvent aussi être chargés depuis n'importe quel dossier avec `build_registry([dossier])`.

```python
from warden.core.context import Context
from warden.core.models import Confidence, Finding, Severity
from warden.core.plugins.base import Plugin


class RobotsTxt(Plugin):
    name = "robots_txt"
    phase = "config"
    description = "Signale un robots.txt qui liste des chemins sensibles"
    requires = ()
    after = ()
    intrusive = False

    async def run(self, ctx: Context) -> list[Finding]:
        response = await ctx.http.get(f"{ctx.target.origin}/robots.txt")
        if response.status_code != 200 or "admin" not in response.text.lower():
            return []
        return [
            self.finding(
                "robots.txt mentionne une zone d'administration",
                severity=Severity.INFO,
                confidence=Confidence.CONFIRMED,
                evidence="Le fichier contient le mot « admin ».",
                request=f"GET {ctx.target.origin}/robots.txt",
            )
        ]
```

Règles à respecter :

| Règle | Pourquoi |
|---|---|
| Utiliser uniquement `ctx.http` pour le réseau | Scope, débit et disjoncteur s'appliquent |
| Nom en `snake_case` minuscule, phase parmi `recon`, `crawl`, `config`, `vuln` | Validé au chargement |
| Retourner une preuve (`evidence`, `request`) | Pas de finding sans justification |
| Renseigner la confiance honnêtement | `confirmed`, `probable`, `tentative` |
| Marquer `intrusive = True` dès qu'une charge de test est envoyée | Désactivé par défaut |
| Lever une exception si le test n'a pas pu avoir lieu | Un plugin qui échoue est visible dans le rapport, un faux « 0 finding » ne l'est pas |
| Déclarer `requires` pour ce dont le plugin a besoin | Le plugin est ignoré proprement si le contexte ne le fournit pas |
| Ne jamais stocker de secret en clair | Masquer avant de renvoyer le finding |

---

## 11. Modèle de données

### Severity et Confidence

`Severity` : `info` < `low` < `medium` < `high` < `critical`.
`Confidence` : `tentative` < `probable` < `confirmed`. Les deux sont comparables (`Severity.HIGH > Severity.LOW`).

### Target

`url`, `scheme`, `host`, `port`, `path` et la propriété `origin`. Construite par `Target.from_url()` : ajoute `https://` si absent, refuse tout schéma autre que http et https, les identifiants dans l'URL, les ports hors plage, les hôtes mal formés.

### Param

`name`, `location` (`query`, `body`, `json`, `header`, `cookie`, `path`), `sample_value`. Immuable.

### Endpoint

`url` normalisée, `method`, `params`, `source` (`crawl`, `robots`, `form`, `js`, `seed`...), `status_code`, `content_type`. `key` (`MÉTHODE|URL sans query`) sert à dédupliquer, `merge()` combine deux observations.

### Finding

| Champ | Description |
|---|---|
| `plugin`, `title` | Origine et titre |
| `severity`, `confidence` | Gravité et fiabilité |
| `endpoint`, `parameter` | Où la faille est observée |
| `description` | Explication |
| `evidence`, `request`, `response` | Preuve |
| `remediation` | Correction recommandée |
| `references`, `cwe`, `owasp` | Références |
| `fingerprint` | Empreinte pour la déduplication |

### ScanResult

Résultat complet d'un scan, lu par le rapport : cible, configuration, dates, endpoints, technologies, sous-domaines, findings, issues de chaque plugin (`PluginOutcome`), compteurs de requêtes.

---

## 12. Les rapports

Tous les exporteurs lisent le même dictionnaire, construit par `report/builder.py`.

### Formats

| Format | Usage |
|---|---|
| **HTML** | Un seul fichier autonome (CSS et JS intégrés, aucune ressource externe). Cartes de sévérité, findings dépliables, filtres, recherche, thème clair ou sombre automatique, impression |
| **Markdown** | Bug bounty, wiki, GitHub |
| **JSON** | Intégration avec d'autres outils. Format de référence pour régénérer les autres |
| **SARIF 2.1.0** | Outils de gestion de vulnérabilités |

Nom de fichier : `warden_<hôte>_<AAAAMMJJ>_<HHMMSS>.<extension>`, dans `output/` par défaut.

### Structure du JSON

```
schema_version   "1.0"
tool             nom et version
generated_at
scan             cible, mode, dates, durée, requêtes, configuration (proxy sans mot de passe)
summary          total, par sévérité, par confiance, plugins, couverture complète ou non
attack_surface   technologies, sous-domaines, endpoints avec paramètres
findings         triés par sévérité puis confiance
coverage         plugins exécutés, ignorés, en erreur
limitations      rappel des limites de l'analyse
```

### Honnêteté du rapport

- Si un plugin a échoué, le rapport affiche un bandeau **Couverture incomplète**, SARIF passe `executionSuccessful` à `false`.
- Les findings de confiance « à vérifier » sont présentés comme des indices.
- Chaque rapport rappelle ses limites.

### Protections

- Les valeurs de `Cookie`, `Set-Cookie`, `Authorization`, `Proxy-Authorization` et `X-Api-Key` sont masquées.
- Les textes longs sont tronqués à 4000 caractères.
- Le HTML est entièrement échappé, les liens `javascript:` sont neutralisés.
- Les fichiers sont écrits de façon atomique (pas de fichier partiel) avec les droits `600`.
- `warden report` refuse d'écraser le rapport source.

### Reconvertir un rapport

```bash
warden report output/warden_example.com_20261214_075035.json -f html,md,sarif
```

---

## 13. Garde-fous et sécurité

| Garde-fou | Détail |
|---|---|
| Périmètre obligatoire | Sans règle de scope, aucune requête n'est envoyée |
| Vérification avant chaque requête | Y compris chaque redirection |
| Exclusions prioritaires | Elles l'emportent sur toute autorisation |
| Intrusifs désactivés par défaut | Avertissement et confirmation si on en coche un |
| Confirmation d'autorisation | Interactif : question finale. Direct : `--yes` ou invite |
| Limitation de débit | 10 requêtes par seconde par défaut, à baisser sur une cible fragile |
| Disjoncteur | Arrêt rapide quand la cible ne répond plus |
| Pas de méthode destructive | Jamais de `PUT` ni `DELETE` envoyés |
| Liens dangereux jamais ouverts | `logout`, `delete`, `remove`... |
| Secrets non conservés | Masqués ou jamais recopiés |
| Rapports en `600` | Un rapport contient des détails d'infrastructure |
| Validation TLS | Certificat vérifié par défaut, désactivation explicite avec `--insecure` |

### Cibles protégées par un pare-feu

Un hébergeur ou un WAF (ModSecurity, Imunify360, CSF, Cloudflare) peut bloquer ton adresse IP quand il voit une rafale de requêtes vers `/.env`, `/.git/HEAD` ou `/phpmyadmin/`. Conseils :

- baisser le débit : `--rate 2` ;
- lancer les plugins par paliers plutôt que `--mode full` d'un coup ;
- si le site t'appartient, mettre ton adresse IP publique en liste blanche ;
- ne pas relancer en boucle : chaque tentative prolonge souvent le bannissement.

---

## 14. Tests

Les tests tournent sur un serveur de laboratoire **local**, sans réseau externe, sauf indication contraire.

| Script | Couvre | Réseau externe |
|---|---|---|
| `tests/live_check.py` | Étapes 1 à 6 : modèles, scope, client HTTP, plugins, CLI, moteur | Oui, sauf `--offline` |
| `tests/report_check.py` | Étape 7 : quatre formats, masquage, injection HTML, écriture, `warden report` | Non |
| `tests/crawl_check.py` | Étape 8 : parseur HTML, crawler, formulaires, JavaScript, limites, cible injoignable | Non |

```bash
python tests/live_check.py --offline
python tests/report_check.py
python tests/crawl_check.py
```

Options de `live_check.py` :

```bash
python tests/live_check.py                       # inclut la cible réelle
python tests/live_check.py --offline             # tests locaux seulement
python tests/live_check.py --step 5              # une seule étape
python tests/live_check.py --rate 2              # plus doux pour la cible
python tests/live_check.py https://mon-site.fr/  # autre cible, à toi
```

### Laboratoire vulnérable

`tests/fixtures/vulnerable_server.py` simule des erreurs de configuration (CORS réfléchi, cookies sans attributs, `.env` et `.git` exposés, `TRACE` activé...) sur `127.0.0.1` :

```bash
python tests/fixtures/vulnerable_server.py 8000
warden scan 127.0.0.1:8000 --mode config-only --yes
```

### Principe de validation sur une cible réelle

Un test sur une vraie cible ne peut pas prédire ses résultats. Les tests réels vérifient donc que chaque plugin s'exécute sans erreur et que ses findings sont bien formés. Pour valider un verdict, compare avec une mesure indépendante, par exemple `curl -sI https://ton-site/` pour les en-têtes.

---

## 15. Dépannage

| Symptôme | Cause probable | Solution |
|---|---|---|
| `ImportError: cannot import name 'X' from 'warden.core.models'` | `core/models/__init__.py` vide | Il doit contenir les réexportations |
| `ImportError ... circular import` au lancement | `warden/__init__.py` contient du code autre que `__version__` | Il ne doit contenir que `__version__ = "0.1.0"` |
| `cannot import name 'SCHEMA_VERSION'` | Fichier vide ou tronqué (`builder.py`) | Le recréer |
| `ConnectTimeout` sur une cible qui répondait | Adresse IP bloquée par un pare-feu | Liste blanche, ou attendre, puis `--rate 2` |
| Plugin `exposed_files` ou `crawler` en erreur « cible injoignable » | Disjoncteur ouvert ou blocage réseau | Même cause, voir ci-dessus |
| `unknown plugin: x` | Nom inconnu | `warden plugins` pour voir la liste |
| Plugin dans « non chargés » au démarrage | Erreur dans le fichier du plugin | Le message d'erreur indique le fichier et la cause |
| Fichiers vides après un copier-coller | `cat > fichier <<'EOF'` vide le fichier dès le début, et un collage interrompu laisse un fichier vide | Éditer avec `nano`, coller **une commande à la fois**, vérifier avec `wc -l` |

### Vérifier qu'aucun fichier n'est vide

```bash
find src -name "*.py" -size 0 ! -name "__init__.py"
```

Seuls certains `__init__.py` peuvent être vides. Les exceptions sont `src/warden/__init__.py` (version) et `src/warden/core/models/__init__.py` (réexportations), qui ne doivent **pas** l'être.

---

## 16. Conventions de code

- Python 3.10 ou plus, annotations de type partout.
- **Aucun commentaire dans le code.** Les noms doivent être explicites et les fonctions courtes. La documentation vit dans ce fichier et dans `docs/`.
- Une responsabilité par fichier.
- Pas de logique dans les `__init__.py` du core (sauf réexportations), pour éviter les imports circulaires.
- Asynchrone par défaut pour tout ce qui touche au réseau.
- Le moteur n'importe jamais `ui/`.
- Formatage et lint avec `ruff` (longueur de ligne 100).

---

## 17. État d'avancement et feuille de route

| Étape | Contenu | État |
|---|---|---|
| 1 | Modèles, scope, outils d'URL | ✅ Fait et testé |
| 2 | Rate limiter, client HTTP, contexte | ✅ Fait et testé |
| 3 | Système de plugins (base, registry, loader, resolver) | ✅ Fait et testé |
| 4 | Interface interactive, CLI | ✅ Fait et testé |
| 5 | Plugins de configuration | ✅ Fait et testé (hors `tls`) |
| 6 | Moteur : événements, scheduler, pipeline, engine | ✅ Fait et testé |
| 7 | Rapports : JSON, Markdown, HTML, SARIF | ✅ Fait, test fourni (`report_check.py`) |
| 8 | Crawl : `crawler`, `forms_params`, `js_endpoints` | ✅ Fait, test fourni (`crawl_check.py`) |
| 8b | **Moteur de signatures pour `tech_detect`** | À faire |
| 9 | Plugins d'injection | À faire |
| 10 | Stockage SQLite et reprise de scan | À faire |
| 11 | Plugins déclaratifs YAML | À faire |
| 12 | Authentification et sessions | À faire |
| 13 | Plugins `dns_info`, `subdomains`, `tls` | À faire |
| 14 | Wrappers d'outils externes (nuclei, ffuf, sqlmap) | À envisager |

### Étape 8b : moteur de signatures pour `tech_detect`

Le plugin actuel ne lit que quatre en-têtes et la balise `generator`. Un site qui masque son serveur (aucun `Server`, aucun cookie) n'est donc pas identifié. La cible est de se rapprocher de WhatWeb et Wappalyzer.

**Principe** : une base de signatures en YAML, séparée du code, comparée à plusieurs sources d'indices.

| Source | Exemple |
|---|---|
| En-têtes HTTP | `Server: nginx/1.25`, `X-Powered-By: PHP/8.2` |
| Noms de cookies | `PHPSESSID`, `laravel_session` |
| Balise `meta` | `generator` |
| URL des scripts et feuilles de style | `jquery-3.6.0.min.js`, `/wp-includes/` |
| Motifs dans le HTML | `/wp-content/`, `/_next/static/`, commentaires |
| DNS et certificat TLS | CDN, hébergeur (dépend de `dns_info` et `tls`) |

**Mécanismes** : extraction de version par expression régulière, score de confiance par indice (la somme monte la confiance), déductions (`implies` : WordPress implique PHP et MySQL), exclusions, et alimentation de `ctx.technologies` pour que les plugins suivants puissent exiger `tech:wordpress`.

**Format de signature envisagé** :

```yaml
WordPress:
  cats: [CMS]
  website: https://wordpress.org
  implies: [PHP, MySQL]
  meta:
    generator: '^WordPress(?: ([\d.]+))?;version:\1'
  html:
    - '/wp-content/(?:themes|plugins|uploads)/;confidence:90'
  scripts: '/wp-includes/'
```

### Étape 9 : plugins d'injection

`sqli`, `xss`, `ssti`, `open_redirect`, `command_injection`. Ils seront intrusifs et ne testeront que les paramètres découverts en phase de crawl. Méthode : réponse de référence (baseline), valeurs de test contrôlées, comparaison (code, taille, contenu, temps), signatures d'erreur, **reproduction avant conclusion**, et niveau de confiance honnête. Détection seulement, jamais d'exploitation. À ne lancer que sur ses propres systèmes ou un laboratoire autorisé.

---

## 18. Limites connues

- Un scanner automatique **ne remplace pas** une analyse manuelle : logique métier, contrôle d'accès complexe et chaînes d'attaque lui échappent.
- Les détections par comportement peuvent produire des faux positifs, d'où le niveau de confiance et la preuve attachés à chaque finding.
- Pas d'exécution de JavaScript : une application monopage qui construit ses liens dynamiquement n'est vue qu'à travers ses fichiers JavaScript. Les routes extraites des scripts sont déduites de motifs : certaines peuvent ne pas exister.
- Pas d'authentification : les zones connectées ne sont pas explorées.
- `security_headers` vérifie la présence des en-têtes, pas la qualité d'une politique (par exemple une CSP trop permissive).
- Le client HTTP lit le corps complet des réponses : une limite de taille est à prévoir.
- `selectolax` est installé mais le parsing HTML utilise `html.parser` de la bibliothèque standard.
- Les profils YAML de `config/` et l'option de reprise de scan (`--resume`) ne sont pas encore implémentés.

---

## 19. Glossaire

| Terme | Définition |
|---|---|
| **Scope** | Périmètre autorisé pour le test |
| **Recon** | Reconnaissance : collecte d'informations sur la cible |
| **Endpoint** | Point d'entrée : URL et méthode HTTP |
| **Finding** | Résultat de détection : faille, mauvaise configuration ou observation |
| **Baseline** | Réponse de référence servant de comparaison |
| **Plugin intrusif** | Plugin qui envoie des charges de test à la cible |
| **Disjoncteur** | Mécanisme qui coupe les requêtes quand la cible ne répond plus |
| **Token bucket** | Algorithme de limitation de débit |
| **Faux 404** | Page d'erreur renvoyée avec un statut 200, source de faux positifs |
| **CORS** | Mécanisme qui contrôle les accès inter-origines du navigateur |
| **CSP** | Politique qui limite les sources de contenu autorisées dans une page |
| **HSTS** | En-tête qui impose HTTPS au navigateur |
| **SQLi, XSS, SSTI** | Injection SQL, injection de script côté client, injection de gabarit côté serveur |
| **SARIF** | Format standard d'échange de résultats d'analyse |
| **CWE** | Classification des types de faiblesses logicielles |
| **OWASP** | Organisation qui publie les références de sécurité web (Top 10) |

---

## Licence

MIT. Voir le fichier `LICENSE`.
