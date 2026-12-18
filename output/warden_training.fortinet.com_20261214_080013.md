# Rapport WARDEN : https://training.fortinet.com/

- **Mode** : full
- **Début** : 2026-12-14T08:00:13+00:00
- **Durée** : 2.96 s
- **Requêtes** : 3 envoyées, 0 bloquées (hors périmètre)
- **Généré le** : 2026-12-14T08:00:16+00:00 par WARDEN 0.1.0

## Résumé

| Sévérité | Nombre |
| --- | --- |
| Critique | 0 |
| Élevée | 0 |
| Moyenne | 2 |
| Faible | 1 |
| Info | 2 |

**5** finding(s). Plugins : 3 exécuté(s), 0 ignoré(s), 0 en erreur.

## Surface d'attaque

### Technologies

- nginx

### Sous-domaines

Aucun sous-domaine découvert.

### Endpoints (1)

| Méthode | URL | Statut | Paramètres |
| --- | --- | --- | --- |
| GET | https://training.fortinet.com/ | 200 | - |

## Findings

### Moyenne (2)

#### Cookie sans attribut Secure

- **Sévérité** : Moyenne
- **Confiance** : Confirmée
- **Où** : `GET https://training.fortinet.com/`
- **Paramètre** : `cookiesession1`
- **Plugin** : `cookies`
- **CWE** : CWE-614
- **OWASP** : A05:2021 Security Misconfiguration

Le cookie « cookiesession1 » ressemble à un cookie de session est émis avec des attributs de protection insuffisants.

**Preuve**

```
Set-Cookie: cookiesession1=****; Expires=Tue, 14 Dec 2027 08:00:16 GMT; Path=/
```

**Requête**

```
GET https://training.fortinet.com/
```

**Recommandation**

Ajouter l'attribut Secure pour que le cookie ne transite jamais en clair.

**Références**

- https://owasp.org/www-community/controls/SecureCookieAttribute

#### Cookie sans attribut HttpOnly

- **Sévérité** : Moyenne
- **Confiance** : Confirmée
- **Où** : `GET https://training.fortinet.com/`
- **Paramètre** : `cookiesession1`
- **Plugin** : `cookies`
- **CWE** : CWE-1004
- **OWASP** : A05:2021 Security Misconfiguration

Le cookie « cookiesession1 » ressemble à un cookie de session est émis avec des attributs de protection insuffisants.

**Preuve**

```
Set-Cookie: cookiesession1=****; Expires=Tue, 14 Dec 2027 08:00:16 GMT; Path=/
```

**Requête**

```
GET https://training.fortinet.com/
```

**Recommandation**

Ajouter l'attribut HttpOnly pour interdire la lecture par JavaScript.

**Références**

- https://owasp.org/www-community/controls/SecureCookieAttribute

### Faible (1)

#### Cookie sans attribut SameSite

- **Sévérité** : Faible
- **Confiance** : Confirmée
- **Où** : `GET https://training.fortinet.com/`
- **Paramètre** : `cookiesession1`
- **Plugin** : `cookies`
- **CWE** : CWE-1275
- **OWASP** : A05:2021 Security Misconfiguration

Le cookie « cookiesession1 » ressemble à un cookie de session est émis avec des attributs de protection insuffisants.

**Preuve**

```
Set-Cookie: cookiesession1=****; Expires=Tue, 14 Dec 2027 08:00:16 GMT; Path=/
```

**Requête**

```
GET https://training.fortinet.com/
```

**Recommandation**

Définir SameSite=Lax ou SameSite=Strict pour limiter les requêtes inter-sites.

**Références**

- https://owasp.org/www-community/controls/SecureCookieAttribute

### Info (2)

#### Technologies détectées

- **Sévérité** : Info
- **Confiance** : Confirmée
- **Où** : `GET https://training.fortinet.com/`
- **Plugin** : `tech_detect`
- **CWE** : CWE-200
- **OWASP** : A05:2021 Security Misconfiguration

Technologies identifiées : nginx.

**Preuve**

```
server: nginx
```

**Requête**

```
GET https://training.fortinet.com/
```

**Recommandation**

Masquer les numéros de version dans les en-têtes et les balises publiques.

#### En-tête Permissions-Policy absent

- **Sévérité** : Info
- **Confiance** : Confirmée
- **Où** : `GET https://training.fortinet.com/`
- **Plugin** : `security_headers`
- **CWE** : CWE-693
- **OWASP** : A05:2021 Security Misconfiguration

La réponse ne contient pas l'en-tête Permissions-Policy attendu.

**Preuve**

```
Permissions-Policy absent de la réponse
```

**Requête**

```
GET https://training.fortinet.com/
```

**Réponse**

```
HTTP 200
content-type: text/html; charset=utf-8
content-length: 16170
connection: keep-alive
server: nginx
date: Mon, 14 Dec 2026 08:00:17 GMT
content-language: en
content-script-type: text/javascript
content-style-type: text/css
x-ua-compatible: IE=edge, IE=edge
cache-control: no-store, no-cache, must-revalidate, no-transform
pragma: no-cache
expires: Mon, 20 Aug 1969 09:23:00 GMT
last-modified: Mon, 14 Dec 2026 08:00:17 GMT
strict-transport-security: max-age=16070400; includeSubDomains, max-age=31536000; includeSubDomains; preload
referrer-policy: strict-origin-when-cross-origin
content-security-policy: frame-ancestors 'self' https://www.tpglearninghub.com.au https://www.vodafonelearning.com.au https://vodhas.stage.kineoplatforms.net https://el03.podc.sl.edst.ibm.com https://dev.training.fortinet.com https://app.smartmobile.fit https://moodle.fitls.com https://enevirtualoe.one.gob.do https://lms.mintic.gov.co https://learning.edx.org https://studio.edx.org https://coursera.org https://educacionsuperior.esit.gob.sv https://aula.esit.gob.sv; upgrade-insecure-requests
x-content-type-options: nosniff
x-frame-options: SAMEORIGIN
x-xss-protection: 1; mode=block
content-encoding: gzip
set-cookie: cookiesession1=****;Expires=Tue, 14 Dec 2027 08:00:17 GMT;Path=/
vary: Accept-Encoding
x-cache: Miss from cloudfront
via: 1.1 09b9ef3d790236399240b999dd55093c.cloudfront.net (CloudFront)
x-amz-cf-pop: LOS50-P4
alt-svc: h3=":443"; ma=86400
x-amz-cf-id: Je-qBpyiCze8I4Xg0R2oH1sRAG2BzbI5CRdvA5Y6Ev_hASJap71agg==
```

**Recommandation**

Restreindre les fonctionnalités du navigateur inutiles (caméra, micro, géolocalisation).

**Références**

- https://owasp.org/www-project-secure-headers/

## Couverture

### Plugins exécutés

| Plugin | Phase | Durée | Findings |
| --- | --- | --- | --- |
| tech_detect | recon | 1.39 s | 1 |
| cookies | config | 0.63 s | 3 |
| security_headers | config | 1.34 s | 1 |

## Limites

- Analyse automatisée : elle ne remplace pas un audit manuel (logique métier, contrôle d'accès, chaînes d'attaque).
- Les findings de confiance « À vérifier » sont des indices à confirmer manuellement.
- Seuls les plugins listés dans la couverture ont été exécutés ; l'absence de finding ne prouve pas l'absence de faille.
- Les valeurs sensibles (cookies, jetons, secrets) sont masquées ou non conservées dans ce rapport.
