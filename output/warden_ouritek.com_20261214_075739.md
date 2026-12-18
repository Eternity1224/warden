# Rapport WARDEN : https://ouritek.com/

- **Mode** : full
- **Début** : 2026-12-14T07:57:39+00:00
- **Durée** : 2.24 s
- **Requêtes** : 5 envoyées, 0 bloquées (hors périmètre)
- **Généré le** : 2026-12-14T07:57:42+00:00 par WARDEN 0.1.0

## Résumé

| Sévérité | Nombre |
| --- | --- |
| Critique | 0 |
| Élevée | 0 |
| Moyenne | 0 |
| Faible | 0 |
| Info | 0 |

**0** finding(s). Plugins : 3 exécuté(s), 0 ignoré(s), 0 en erreur.

## Surface d'attaque

### Technologies

Aucune technologie détectée.

### Sous-domaines

Aucun sous-domaine découvert.

### Endpoints (2)

| Méthode | URL | Statut | Paramètres |
| --- | --- | --- | --- |
| GET | https://ouritek.com/ | 200 | name (query), email (query), company (query), project_type (query), message (query), website (query) |
| GET | https://ouritek.com/contact.php | - | - |

## Findings

Aucun finding.

## Couverture

### Plugins exécutés

| Plugin | Phase | Durée | Findings |
| --- | --- | --- | --- |
| crawler | crawl | 1.39 s | 0 |
| forms_params | crawl | 0.01 s | 0 |
| js_endpoints | crawl | 0.66 s | 0 |

## Limites

- Analyse automatisée : elle ne remplace pas un audit manuel (logique métier, contrôle d'accès, chaînes d'attaque).
- Les findings de confiance « À vérifier » sont des indices à confirmer manuellement.
- Seuls les plugins listés dans la couverture ont été exécutés ; l'absence de finding ne prouve pas l'absence de faille.
- Les valeurs sensibles (cookies, jetons, secrets) sont masquées ou non conservées dans ce rapport.
