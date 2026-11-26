# Système d'authentification

API REST d'authentification construite avec **Express 5**, **MongoDB (Mongoose)** et **JWT**, avec envoi d'emails via **Resend**.

## Fonctionnalités

- Inscription avec vérification de l'adresse email par code à 6 chiffres
- Connexion par email et mot de passe
- Double authentification (2FA) par email, activable et désactivable
- Mot de passe oublié et réinitialisation par code
- Modification du mot de passe depuis le profil
- Consultation de la session et déconnexion (invalidation de tous les jetons)
- Modification du profil (nom, prénom, téléphone)
- Changement d'adresse email, confirmé par un code envoyé à la nouvelle adresse
- Suppression du compte, avec effacement des données personnelles
- Rôles `user` et `admin`, avec des routes d'administration
- Alerte par email lors d'une connexion depuis un nouvel appareil

## Sécurité

- Mots de passe et codes OTP hachés avec bcrypt
- Codes valables 10 minutes, 3 essais maximum par code (comptés de façon atomique)
- Limitation du nombre de requêtes par IP sur les routes sensibles
- Verrouillage temporaire du compte (15 minutes) après 5 mots de passe incorrects, avec email d'alerte. « Mot de passe oublié » reste disponible et débloque le compte
- Alerte par email si le bon mot de passe est saisi sur un compte verrouillé (mot de passe possiblement compromis)
- Suppression automatique des comptes non vérifiés après 24 h, pour qu'on ne puisse pas réserver l'email ou le téléphone d'autrui
- Journal des événements de sécurité (`[SECURITY]` : verrouillage, tentative sur un compte verrouillé, mot de passe possiblement compromis, nouvel appareil, changement d'email, changement de rôle, accès refusé, suppression de compte), avec l'id du compte et l'IP, sans email ni mot de passe
- En-têtes de sécurité HTTP via `helmet` (HSTS, `nosniff`, retrait de `X-Powered-By`…)
- Réponses neutres pour ne pas révéler si un compte existe (connexion, vérification d'email, renvoi de code, mot de passe oublié)
- JWT stockés dans des cookies `HttpOnly`, `SameSite=Strict` (et `Secure` en production) : illisibles en JavaScript et jamais envoyés depuis un autre site
- JWT minimal (`sub`, `tv`), signé en HS256, sans donnée personnelle
- Jetons d'accès et jetons 2FA séparés par leur audience : l'un ne peut pas remplacer l'autre
- Invalidation des sessions via `tokenVersion` (déconnexion, réinitialisation ou modification du mot de passe)
- Validation stricte des types en entrée, ce qui empêche l'injection NoSQL
- Échappement HTML des données insérées dans les emails

## Prérequis

- Node.js 18 ou plus récent
- Une instance MongoDB
- Un compte [Resend](https://resend.com) avec un domaine d'envoi vérifié

## Installation

```bash
git clone <url-du-depot>
cd Auth_System
npm install
cp .env.example .env
```

Remplissez ensuite le fichier `.env`.

## Configuration

| Variable | Description | Exemple |
|---|---|---|
| `NODE_ENV` | `production` active le flag `Secure` des cookies (HTTPS obligatoire) | `development` |
| `FRONTEND_URL` | Origine(s) du front autorisées par CORS, séparées par des virgules. Vide : même origine uniquement | `http://localhost:5173` |
| `TRUST_PROXY` | Nombre de proxys devant l'API (`1` derrière Nginx ou un hébergeur). Vide si l'API est exposée directement. Ne jamais mettre `true` | `1` |
| `APP_NAME` | Nom affiché comme expéditeur des emails | `Systeme d'authentification` |
| `PORT` | Port d'écoute du serveur | `3000` |
| `MONGODB_URL` | URL de connexion MongoDB | `mongodb://localhost:27017/auth_system` |
| `JWT_SECRET` | Secret de signature des JWT (long et aléatoire) | voir ci-dessous |
| `JWT_EXPIRES_IN` | Durée de validité des jetons d'accès | `1d` |
| `RESEND_API_KEY` | Clé API Resend | `re_...` |
| `DOMAIN` | **Adresse email complète** de l'expéditeur, sur un domaine vérifié dans Resend | `noreply@mondomaine.com` |

Pour générer un secret JWT :

```bash
node -e "console.log(require('crypto').randomBytes(64).toString('hex'))"
```

## Lancement

```bash
npm start
```

Le serveur se connecte à MongoDB puis écoute sur `http://127.0.0.1:<PORT>`. Il s'arrête proprement sur `SIGINT` et `SIGTERM`.

### Créer le premier administrateur

Inscrivez-vous et vérifiez votre email normalement, puis :

```bash
npm run make-admin -- votre@email.com
```

Les administrateurs suivants peuvent ensuite être nommés via `PATCH /api/admin/users/:id/role`.

## Structure du projet

```
├── app.js                     # Point d'entrée : Express, routes, démarrage
├── config/
│   ├── DB.js                  # Connexion et déconnexion MongoDB
│   ├── cors.js                # Origines autorisées (FRONTEND_URL)
│   └── email.js               # Envoi d'emails (Resend)
├── controller/                # Validation des requêtes et réponses HTTP
├── service/
│   ├── auth.service.js        # Inscription, connexion, vérification 2FA, mot de passe oublié
│   ├── account.service.js     # Mot de passe, activation 2FA, profil, email, suppression
│   ├── admin.service.js       # Liste des comptes, rôles
│   └── device.service.js      # Appareils connus, alerte nouvel appareil
├── model/                     # Schéma Mongoose de l'utilisateur
├── middleware/
│   ├── auth.middleware.js     # requireAuth : vérification du jeton d'accès
│   ├── role.middleware.js     # requireRole("admin") : contrôle du rôle
│   ├── errorhandler.js        # Conversion des erreurs en réponses HTTP
│   ├── rateLimiter.middleware.js
│   └── verifiedEmail.middleware.js
├── routes/                    # auth, account et admin
├── scripts/make-admin.js      # Nomme le premier administrateur
└── utils/                     # JWT, bcrypt, OTP, cookies, validateurs, helpers
```

## API

Les routes sont réparties en trois groupes : `/api/auth` (authentification), `/api/account` (compte de l'utilisateur connecté) et `/api/admin` (réservé aux administrateurs). Les corps de requête et les réponses sont en JSON.

### Authentification par cookies

Aucun jeton n'apparaît dans les réponses JSON. Le serveur pose trois cookies `HttpOnly` :

| Cookie | Posé par | Envoyé à | Durée |
|---|---|---|---|
| `access_token` | `/verify-email`, `/signin` (sans 2FA), `/2fa/verify`, `/change-password`, `/email/change/confirm` | toutes les routes (`Path=/`) | `JWT_EXPIRES_IN` |
| `mfa_token` | `/signin` (avec 2FA) | `/api/auth/2fa/verify` uniquement | 10 minutes |
| `device_id` | `/verify-email`, `/signin`, `/2fa/verify` | `/api/auth` uniquement | 1 an |

`device_id` est un identifiant aléatoire qui permet de reconnaître l'appareil. Seul son hash est stocké en base.

Le front et l'API doivent être sur le **même site**, car les cookies sont en `SameSite=Strict`. Côté front, les requêtes doivent inclure les cookies : c'est automatique pour une même origine avec `fetch`. Si le front est sur une autre origine (autre sous-domaine ou autre port, par exemple `localhost:5173` en développement), ajoutez-la dans `FRONTEND_URL` et utilisez `credentials: "include"` avec `fetch` (ou `withCredentials: true` avec axios).

Pour savoir si l'utilisateur est connecté, le front appelle `GET /session`.

#### `/api/auth`

| Méthode | Route | Auth | Corps | Limite (par IP / 15 min) |
|---|---|---|---|---|
| POST | `/signup` | | `nom`, `prenom`, `email`, `password`, `phone` | 5* |
| POST | `/verify-email` | | `email`, `otp` | 10** |
| POST | `/resend-email-otp` | | `email` | 5* |
| POST | `/signin` | | `email`, `password` | 10*** |
| POST | `/2fa/verify` | cookie `mfa_token` | `otp` | 10** |
| POST | `/forgot-password` | | `email` | 5* |
| POST | `/reset-password` | | `email`, `otp`, `newPassword` | 10** |
| GET | `/session` | Oui | | |
| POST | `/logout` | Oui | | |

#### `/api/account` (utilisateur connecté)

| Méthode | Route | Corps | Limite (par IP / 15 min) |
|---|---|---|---|
| POST | `/change-password` | `currentPassword`, `newPassword` | 10*** |
| POST | `/2fa/enable` | | 5* |
| POST | `/2fa/enable/confirm` | `otp` | 10** |
| POST | `/2fa/disable` | `password` | 10*** |
| PATCH | `/profile` | `nom`, `prenom`, `phone` (au moins un) | |
| POST | `/email/change` | `newEmail`, `password` | 5* |
| POST | `/email/change/confirm` | `otp` | 10** |
| DELETE | `/` | `password` | 10*** |

#### `/api/admin` (rôle `admin`)

| Méthode | Route | Corps / paramètres |
|---|---|---|
| GET | `/users` | `?page=1&limit=20` (100 maximum) |
| PATCH | `/users/:id/role` | `role` : `user` ou `admin` |

Les routes portant le même nombre d'astérisques partagent le même compteur.

**Règles de validation :**
- Mot de passe : 8 caractères minimum (72 octets maximum), avec au moins une majuscule, une minuscule et un chiffre
- `otp` : chaîne de 6 chiffres (`"123456"`, pas un nombre)
- `nom` et `prenom` : 1 à 50 caractères

### Parcours d'inscription

1. `POST /signup` : crée le compte et envoie un code par email. Un compte non vérifié sous 24 h est supprimé automatiquement.
2. `POST /verify-email` avec `{ email, otp }` : renvoie `{ user }` et pose le cookie `access_token`

### Parcours de connexion

Sans 2FA, `POST /signin` renvoie directement `{ user }` et pose le cookie `access_token`.

Avec 2FA activée :

1. `POST /signin` renvoie `{ twoFactorRequired: true }`, pose le cookie `mfa_token` et envoie un code par email
2. `POST /2fa/verify` avec `{ otp }` renvoie `{ user }`, efface `mfa_token` et pose `access_token`

Le cookie `mfa_token` prouve que le mot de passe a été validé. Il est valable 10 minutes et ne donne accès à aucune route protégée.

### Réinitialisation du mot de passe

1. `POST /forgot-password` avec `{ email }`. La réponse est la même que le compte existe ou non.
2. `POST /reset-password` avec `{ email, otp, newPassword }`. Toutes les sessions ouvertes sont invalidées, le compte est débloqué et, s'il ne l'était pas, l'email est marqué comme vérifié.

### Modification du mot de passe (profil)

`POST /api/account/change-password` avec `{ currentPassword, newPassword }` (utilisateur connecté). Le nouveau mot de passe doit respecter les règles ci-dessus et être différent de l'actuel. Les autres sessions sont déconnectées et le cookie `access_token` est remplacé : l'utilisateur reste connecté sur l'appareil courant. Un email de notification est envoyé.

### Modification du profil

`PATCH /api/account/profile` avec un ou plusieurs des champs `nom`, `prenom` et `phone`. Les autres champs (`role`, `email`…) sont ignorés. Un téléphone déjà utilisé renvoie 409.

### Changement d'adresse email

1. `POST /api/account/email/change` avec `{ newEmail, password }` envoie un code à la **nouvelle** adresse. Le mot de passe est exigé pour qu'une session volée ne suffise pas à détourner le compte. Si l'adresse est déjà prise, la réponse est la même mais aucun code n'est envoyé.
2. `POST /api/account/email/change/confirm` avec `{ otp }` applique le changement. L'**ancienne** adresse est prévenue, les autres sessions sont déconnectées et le cookie `access_token` est remplacé.

### Suppression du compte

`DELETE /api/account` avec `{ password }`. Le compte est désactivé (`isActive: false`, `deletedAt`) et **anonymisé** : nom, prénom, email, téléphone, mot de passe, codes et appareils sont effacés. L'email et le téléphone peuvent ensuite servir à un nouveau compte. Toutes les sessions sont déconnectées et un email de confirmation est envoyé à l'ancienne adresse.

### Rôles

Le rôle est lu en base à chaque requête : une promotion ou une rétrogradation s'applique immédiatement, sans reconnexion. Un administrateur ne peut pas modifier son propre rôle. Pour protéger une nouvelle route :

```js
import { requireRole } from "../middleware/role.middleware.js";
router.get("/stats", requireAuth, requireRole("admin"), statsController);
```

### Alerte nouvel appareil

Chaque connexion réussie enregistre l'appareil (10 derniers par compte). Une connexion depuis un appareil inconnu envoie un email avec la date, l'IP et le navigateur. Le premier appareil d'un compte ne déclenche pas d'alerte. Effacer ses cookies ou changer de navigateur compte comme un nouvel appareil.

### Exemple

```bash
# Connexion : le cookie est enregistré dans cookies.txt
curl -c cookies.txt -X POST http://127.0.0.1:3000/api/auth/signin \
  -H "Content-Type: application/json" \
  -d '{"email":"jean@example.com","password":"MotDePasse1"}'

# Route protégée : le cookie est renvoyé depuis cookies.txt
curl -b cookies.txt http://127.0.0.1:3000/api/auth/session
```

En développement (`NODE_ENV=development`), les cookies ne sont pas `Secure`, donc ils fonctionnent en HTTP local.

## Erreurs

Les erreurs ont toujours la forme `{ "message": "..." }`.

| Code | Signification |
|---|---|
| 400 | Données invalides, code incorrect ou expiré, ou mot de passe actuel incorrect (`/api/account/change-password`, `/api/account/2fa/disable`) |
| 401 | Non authentifié, identifiants incorrects ou session expirée |
| 403 | Email non vérifié, ou rôle insuffisant |
| 409 | Un compte existe déjà avec cet email ou ce téléphone |
| 429 | Trop de requêtes, ou trop d'essais sur un code |
| 502 | Échec de l'envoi d'un email |
| 500 | Erreur interne (détails journalisés côté serveur uniquement) |
