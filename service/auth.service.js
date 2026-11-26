import User from '../model/user.model.js';
import { hashPassword, comparePassword, generateAccessToken, generateMfaToken, verifyMfaToken } from "../utils/TokenPassword.js";
import { generateOtp, hashOtp, compareOtp, getOtpExpiry, isOtpExpired } from "../utils/otp.js";
import { renderUser } from "../utils/renderuser.js";
import escapeHtml from "../utils/escapehtml.js";
import { sendEmail, sendNotification } from "../config/email.js";
import httpError from "../utils/httpError.js";
import securityLog from "../utils/securityLog.js";
import { registerLoginDevice } from "./device.service.js";

const MAX_OTP_ATTEMPTS = 3;

// Hash factice comparé quand l'email est inconnu, pour que la réponse prenne
// le même temps que l'email existe ou non (sinon le délai révèle les comptes).
const DUMMY_PASSWORD_HASH = await hashPassword("dummy-password-for-timing");

const INVALID_CODE = "Code invalide ou expiré.";
const INVALID_CREDENTIALS = "Email ou mot de passe incorrect.";

// Verrouillage temporaire d'un compte après trop d'échecs de mot de passe.
const MAX_LOGIN_ATTEMPTS = 5;
const LOCK_DURATION_MS = 15 * 60 * 1000;

function isLocked(user) {
    return Boolean(user.lockUntil) && user.lockUntil.getTime() > Date.now();
};

// Compte un échec de façon atomique (pipeline MongoDB) pour que des requêtes
// parallèles ne puissent pas dépasser la limite. Si un ancien verrou a expiré,
// le compteur repart de 1. Renvoie le document mis à jour.
async function registerFailedLogin(userId) {
    const now = new Date();
    const lockExpired = { $and: [{ $ne: [{ $ifNull: ["$lockUntil", null] }, null] }, { $lte: ["$lockUntil", now] }] };

    return User.findOneAndUpdate(
        { _id: userId },
        [
            { $set: {
                failedLoginAttempts: { $cond: [lockExpired, 1, { $add: [{ $ifNull: ["$failedLoginAttempts", 0] }, 1] }] },
                lockUntil: { $cond: [lockExpired, null, { $ifNull: ["$lockUntil", null] }] },
            } },
            { $set: {
                lockUntil: { $cond: [
                    { $gte: ["$failedLoginAttempts", MAX_LOGIN_ATTEMPTS] },
                    new Date(now.getTime() + LOCK_DURATION_MS),
                    "$lockUntil",
                ] },
            } },
        ],
        { returnDocument: "after", updatePipeline: true }
    );
};

// Le bon mot de passe a été saisi sur un compte verrouillé : soit l'utilisateur
// lui-même (après plusieurs fautes de frappe), soit un attaquant qui l'a trouvé.
// On prévient le titulaire, une seule fois par verrouillage (mise à jour atomique).
async function alertPossibleCompromise(user, ip) {
    const claimed = await User.updateOne(
        { _id: user._id, compromiseAlertLockUntil: { $ne: user.lockUntil } },
        { $set: { compromiseAlertLockUntil: user.lockUntil } }
    );
    if (claimed.modifiedCount === 0) return; // alerte déjà envoyée pour ce verrou

    securityLog("PASSWORD_POSSIBLY_COMPROMISED", { userId: String(user._id), ip });
    await sendNotification(user.email, "Alerte de sécurité sur votre compte", `<p>Bonjour ${escapeHtml(user.prenom)},</p><p>Votre mot de passe correct vient d'être saisi alors que votre compte était verrouillé suite à plusieurs tentatives échouées.</p><p><strong>Si c'était vous</strong>, vous pourrez vous connecter normalement à la fin du verrouillage.</p><p><strong>Si ce n'était pas vous</strong>, votre mot de passe est probablement connu d'une autre personne : changez-le dès maintenant via « Mot de passe oublié » et activez la double authentification.</p>`);
};

const OTP_FIELDS = {
    email: { code: "emailotp", expires: "emailOtpExpires", attempts: "emailOtpAttempts" },
    a2f: { code: "a2fotp", expires: "a2fOtpExpires", attempts: "a2fOtpAttempts" },
    resetPassword: { code: "resetPasswordOtp", expires: "resetPasswordOtpExpires", attempts: "resetPasswordOtpAttempts" },
    emailChange: { code: "emailChangeOtp", expires: "emailChangeOtpExpires", attempts: "emailChangeOtpAttempts" },
};

// Vérifie un code OTP en comptant les essais. L'essai est compté en base de façon
// atomique AVANT la comparaison, pour que des requêtes parallèles ne puissent pas
// dépasser la limite. En cas de succès, le code est effacé sur `user` (à sauvegarder
// par l'appelant).
export async function verifyOtpOrThrow(user, type, otp) {
    const { code, expires, attempts } = OTP_FIELDS[type];

    if (!user[code] || isOtpExpired(user[expires])) {
        const error = new Error("Code invalide ou expiré.");
        error.statusCode = 400;
        throw error;
    };

    const result = await User.updateOne(
        // $not/$gte (plutôt que $lt) accepte aussi les anciens comptes sans ce champ.
        { _id: user._id, [code]: user[code], [attempts]: { $not: { $gte: MAX_OTP_ATTEMPTS } } },
        { $inc: { [attempts]: 1 } }
    );
    if (result.modifiedCount === 0) {
        const error = new Error("Trop de tentatives. Veuillez demander un nouveau code.");
        error.statusCode = 429;
        throw error;
    };
    user[attempts] += 1; // garde le document en mémoire synchronisé avec la base

    if (!(await compareOtp(otp, user[code]))) {
        const error = new Error("Code invalide ou expiré.");
        error.statusCode = 400;
        throw error;
    };

    user[code] = null;
    user[expires] = null;
    user[attempts] = 0;
};

export async function signUpService (userData) {
    const { nom, prenom, normalizedEmail, password, phone } = userData;

    const existUser = await User.findOne({ $or: [{ email: normalizedEmail }, { phone }] });
    if (existUser) {
        const error = new Error("L'utilisateur existe déjà avec cet email ou ce numéro de téléphone.");
        error.statusCode = 409;
        throw error;
    };

    const hashedPassword = await hashPassword(password);

    const otp = generateOtp();
    const hashedOtp = await hashOtp(otp);

    const newUser = new User({
        nom,
        prenom,
        email: normalizedEmail,
        password: hashedPassword,
        phone,
        emailotp: hashedOtp,
        emailOtpExpires: getOtpExpiry(),
        emailOtpAttempts: 0,
    });
    await newUser.save();

    try {
        await sendEmail(newUser.email, "Vérifiez votre adresse email", `<p>Bonjour ${escapeHtml(newUser.prenom)},</p><p>Votre code de vérification est : <strong>${otp}</strong></p><p>Ce code expire dans 10 minutes.</p>`);
    } catch (error) {
        // Sans le code, le compte serait bloqué et l'email/téléphone réservés :
        // on annule l'inscription pour que l'utilisateur puisse réessayer.
        await User.deleteOne({ _id: newUser._id });
        throw error;
    };

    const publicUser = await renderUser(newUser);
    return { user: publicUser };
};

// `ctx` = { ip, userAgent, deviceId } : contexte de connexion fourni par le contrôleur.
export async function verifyEmailService (email, otp, ctx = {}) {
    const user = await User.findOne({ email });
    // Même réponse qu'un mauvais code : ne révèle ni l'existence du compte ni son état.
    if (!user || user.emailVerified) {
        throw httpError(400, INVALID_CODE);
    };

    await verifyOtpOrThrow(user, "email", otp);

    user.emailVerified = true;
    await user.save();

    await sendNotification(user.email, "Bienvenue sur notre application", `<p>Bonjour ${escapeHtml(user.prenom)},</p><p>Votre email a été vérifié avec succès. Nous sommes ravis de vous compter dans notre communauté.</p>`);

    const deviceId = await registerLoginDevice(user, ctx, { alertOnNewDevice: false });
    return { user: renderUser(user), token: generateAccessToken(user), deviceId };
};

export async function resendEmailOtpService (email) {
    const user = await User.findOne({ email });
    // Compte inconnu ou déjà vérifié : on sort silencieusement (réponse identique).
    if (!user || user.emailVerified) {
        return;
    };

    const otp = generateOtp();
    user.emailotp = await hashOtp(otp);
    user.emailOtpExpires = getOtpExpiry();
    user.emailOtpAttempts = 0;
    await user.save();

    // Un échec d'envoi n'est que journalisé : renvoyer une erreur ici
    // révélerait que le compte existe.
    await sendNotification(user.email, "Vérifiez votre adresse email", `<p>Votre nouveau code de vérification est : <strong>${otp}</strong></p><p>Ce code expire dans 10 minutes.</p>`);
};

export async function signInService (email, password, ctx = {}) {
    const { ip } = ctx;
    const user = await User.findOne({ email });
    // Même message et même durée (bcrypt toujours exécuté) que l'email existe ou non.
    const passwordOk = await comparePassword(password, user ? user.password : DUMMY_PASSWORD_HASH);
    if (!user) {
        throw httpError(401, INVALID_CREDENTIALS);
    };

    // Compte verrouillé : refusé même avec le bon mot de passe. Même réponse qu'un
    // mauvais mot de passe pour ne pas révéler que le compte existe ; l'utilisateur
    // a été prévenu par email au moment du verrouillage.
    if (isLocked(user)) {
        securityLog("LOGIN_ATTEMPT_ON_LOCKED_ACCOUNT", { userId: String(user._id), ip, passwordCorrect: passwordOk, lockUntil: user.lockUntil });
        if (passwordOk) {
            await alertPossibleCompromise(user, ip);
        };
        throw httpError(401, INVALID_CREDENTIALS);
    };

    if (!passwordOk) {
        const updated = await registerFailedLogin(user._id);
        // Égalité stricte : un seul des appels parallèles déclenche l'alerte.
        if (updated?.failedLoginAttempts === MAX_LOGIN_ATTEMPTS) {
            securityLog("ACCOUNT_LOCKED", { userId: String(user._id), ip, lockUntil: updated.lockUntil });
            await sendNotification(user.email, "Compte temporairement verrouillé", `<p>Bonjour ${escapeHtml(user.prenom)},</p><p>Suite à ${MAX_LOGIN_ATTEMPTS} tentatives de connexion échouées, votre compte est verrouillé pendant ${LOCK_DURATION_MS / 60000} minutes.</p><p>Si vous n'êtes pas à l'origine de ces tentatives, réinitialisez votre mot de passe via « Mot de passe oublié » : cela débloquera aussi votre compte.</p>`);
        };
        throw httpError(401, INVALID_CREDENTIALS);
    };

    // Mot de passe correct : on efface l'historique d'échecs.
    if (user.failedLoginAttempts || user.lockUntil) {
        user.failedLoginAttempts = 0;
        user.lockUntil = null;
        await user.save();
    };

    if (!user.emailVerified) {
        const error = new Error("Veuillez vérifier votre adresse email avant de vous connecter.");
        error.statusCode = 403;
        throw error;
    };

    if (user.a2fEnabled) {
        const otp = generateOtp();
        user.a2fotp = await hashOtp(otp);
        user.a2fOtpExpires = getOtpExpiry();
        user.a2fOtpAttempts = 0;
        await user.save();

        await sendEmail(user.email, "Votre code de connexion", `<p>Votre code de vérification est : <strong>${otp}</strong></p><p>Ce code expire dans 10 minutes.</p>`);

        return { twoFactorRequired: true, mfaToken: generateMfaToken(user) };
    };

    const deviceId = await registerLoginDevice(user, ctx);
    return { user: renderUser(user), token: generateAccessToken(user), deviceId };
};

// Deuxième étape de la connexion : exige le jeton délivré par signInService
// (preuve que le mot de passe a été validé) en plus du code reçu par email.
export async function verify2faService (mfaToken, otp, ctx = {}) {
    let payload;
    try {
        payload = verifyMfaToken(mfaToken);
    } catch {
        throw httpError(401, "Vérification expirée ou invalide. Veuillez vous reconnecter.");
    };

    const user = await User.findById(payload.sub);
    // tokenVersion change à la déconnexion et au changement de mot de passe.
    if (!user || user.tokenVersion !== payload.tv || !user.a2fEnabled) {
        throw httpError(401, "Vérification expirée ou invalide. Veuillez vous reconnecter.");
    };

    await verifyOtpOrThrow(user, "a2f", otp);
    await user.save();

    const deviceId = await registerLoginDevice(user, ctx);
    return { user: renderUser(user), token: generateAccessToken(user), deviceId };
};

export async function forgotPasswordService (email) {
    const user = await User.findOne({ email });
    if (!user) {
        // On ne révèle jamais si l'email existe ou non : on sort silencieusement.
        return;
    };

    const otp = generateOtp();
    user.resetPasswordOtp = await hashOtp(otp);
    user.resetPasswordOtpExpires = getOtpExpiry();
    user.resetPasswordOtpAttempts = 0;
    await user.save();

    // Un échec d'envoi n'est que journalisé : renvoyer une erreur ici
    // révélerait que le compte existe.
    await sendNotification(user.email, "Réinitialisation de mot de passe", `<p>Votre code de réinitialisation est : <strong>${otp}</strong></p><p>Ce code expire dans 10 minutes. Si vous n'êtes pas à l'origine de cette demande, ignorez cet email.</p>`);
};

export async function resetPasswordService (email, otp, newPassword) {
    const user = await User.findOne({ email });
    if (!user) {
        // Même message que pour un code invalide, pour éviter l'énumération de comptes.
        throw httpError(400, INVALID_CODE);
    };

    await verifyOtpOrThrow(user, "resetPassword", otp);

    user.password = await hashPassword(newPassword);
    user.tokenVersion += 1; // invalide toutes les sessions ouvertes avec l'ancien mot de passe
    // Le code reçu par email prouve la possession du compte et de l'adresse :
    // on le débloque et on considère l'email comme vérifié.
    user.failedLoginAttempts = 0;
    user.lockUntil = null;
    if (!user.emailVerified) {
        user.emailVerified = true;
        user.emailotp = null;
        user.emailOtpExpires = null;
        user.emailOtpAttempts = 0;
    };
    await user.save();

    await sendNotification(user.email, "Mot de passe modifié", `<p>Bonjour ${escapeHtml(user.prenom)},</p><p>Votre mot de passe vient d'être modifié. Si vous n'êtes pas à l'origine de cette action, contactez le support immédiatement.</p>`);
};

export async function logoutService (userId) {
    await User.updateOne({ _id: userId }, { $inc: { tokenVersion: 1 } });
};

export async function getSessionService(userId) {

  const user = await User.findById(userId);
  if (!user) {
    const error = new Error("Utilisateur introuvable");
    error.statusCode = 401;
    throw error;
  };

  const normalizedUser = await renderUser(user);

  return normalizedUser;
};
