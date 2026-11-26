import crypto from "crypto";
import User from "../model/user.model.js";
import { hashPassword, comparePassword, generateAccessToken } from "../utils/TokenPassword.js";
import { generateOtp, hashOtp, getOtpExpiry } from "../utils/otp.js";
import { renderUser } from "../utils/renderuser.js";
import escapeHtml from "../utils/escapehtml.js";
import httpError from "../utils/httpError.js";
import securityLog from "../utils/securityLog.js";
import { sendEmail, sendNotification } from "../config/email.js";
import { verifyOtpOrThrow } from "./auth.service.js";

async function findUserOrThrow(userId) {
    const user = await User.findById(userId);
    if (!user) {
        throw httpError(401, "Utilisateur introuvable.");
    };
    return user;
};

// 400 et non 401 : la session est valide, seul le mot de passe saisi est faux.
async function checkPasswordOrThrow(user, password) {
    if (!(await comparePassword(password, user.password))) {
        throw httpError(400, "Mot de passe incorrect.");
    };
};

// ---------- Mot de passe ----------

// Changement de mot de passe depuis le profil (utilisateur connecté).
// Renvoie un nouveau jeton : l'incrément de tokenVersion déconnecte toutes les
// autres sessions, mais l'utilisateur reste connecté sur celle-ci.
export async function changePasswordService (userId, currentPassword, newPassword) {
    const user = await findUserOrThrow(userId);

    if (!(await comparePassword(currentPassword, user.password))) {
        // 400 et non 401 : l'utilisateur est bien authentifié, seul le mot de passe
        // saisi est faux (un 401 ferait croire au front que la session a expiré).
        throw httpError(400, "Mot de passe actuel incorrect.");
    };

    if (await comparePassword(newPassword, user.password)) {
        throw httpError(400, "Le nouveau mot de passe doit être différent de l'actuel.");
    };

    user.password = await hashPassword(newPassword);
    user.tokenVersion += 1;
    await user.save();

    await sendNotification(user.email, "Mot de passe modifié", `<p>Bonjour ${escapeHtml(user.prenom)},</p><p>Votre mot de passe vient d'être modifié depuis votre profil. Si vous n'êtes pas à l'origine de cette action, réinitialisez-le immédiatement et contactez le support.</p>`);

    return { user: renderUser(user), token: generateAccessToken(user) };
};

// ---------- Double authentification (2FA) ----------
// La vérification du code à la connexion (verify2faService) reste dans auth.service.js.

export async function requestEnable2faService (userId) {
    const user = await findUserOrThrow(userId);

    if (user.a2fEnabled) {
        throw httpError(400, "Le 2FA est déjà activé.");
    };

    const otp = generateOtp();
    user.a2fotp = await hashOtp(otp);
    user.a2fOtpExpires = getOtpExpiry();
    user.a2fOtpAttempts = 0;
    await user.save();

    await sendEmail(user.email, "Activation du 2FA", `<p>Votre code d'activation du 2FA est : <strong>${otp}</strong></p><p>Ce code expire dans 10 minutes.</p>`);
};

export async function confirmEnable2faService (userId, otp) {
    const user = await findUserOrThrow(userId);

    await verifyOtpOrThrow(user, "a2f", otp);

    user.a2fEnabled = true;
    await user.save();

    await sendNotification(user.email, "2FA activé", `<p>Bonjour ${escapeHtml(user.prenom)},</p><p>Le 2FA a été activé avec succès sur votre compte. Si vous n'êtes pas à l'origine de cette action, contactez le support immédiatement.</p>`);

    return renderUser(user);
};

export async function disable2faService (userId, password) {
    const user = await findUserOrThrow(userId);

    await checkPasswordOrThrow(user, password);

    user.a2fEnabled = false;
    user.a2fotp = null;
    user.a2fOtpExpires = null;
    user.a2fOtpAttempts = 0;
    await user.save();

    await sendNotification(user.email, "2FA désactivé", `<p>Bonjour ${escapeHtml(user.prenom)},</p><p>Le 2FA a été désactivé sur votre compte. Si vous n'êtes pas à l'origine de cette action, contactez le support immédiatement.</p>`);

    return renderUser(user);
};

// ---------- Profil ----------

// Seuls nom, prénom et téléphone sont modifiables ici (jamais le rôle ni l'email).
export async function updateProfileService(userId, changes) {
    const user = await findUserOrThrow(userId);

    for (const field of ["nom", "prenom", "phone"]) {
        if (changes[field] !== undefined) user[field] = changes[field];
    };

    // Un téléphone déjà utilisé provoque une erreur 11000, convertie en 409 par errorhandler.
    await user.save();
    return renderUser(user);
};

// ---------- Suppression du compte ----------

// Suppression « douce » avec anonymisation : la ligne reste en base (isActive,
// deletedAt) mais toutes les données personnelles sont effacées. L'email et le
// téléphone sont libérés et peuvent servir à créer un nouveau compte.
export async function deleteAccountService(userId, password) {
    const user = await findUserOrThrow(userId);
    await checkPasswordOrThrow(user, password);

    const originalEmail = user.email;
    const originalPrenom = user.prenom;
    const id = String(user._id);

    user.set({
        nom: "Supprimé",
        prenom: "Supprimé",
        email: `deleted-${id}@deleted.invalid`,
        phone: `deleted-${id}`,
        // Mot de passe aléatoire jamais communiqué : plus aucune connexion possible.
        password: await hashPassword(crypto.randomBytes(32).toString("hex")),
        isActive: false,
        deletedAt: new Date(),
        a2fEnabled: false,
        a2fotp: null,
        a2fOtpExpires: null,
        emailotp: null,
        emailOtpExpires: null,
        resetPasswordOtp: null,
        resetPasswordOtpExpires: null,
        pendingEmail: null,
        emailChangeOtp: null,
        emailChangeOtpExpires: null,
        knownDevices: [],
        failedLoginAttempts: 0,
        lockUntil: null,
    });
    user.tokenVersion += 1; // déconnecte toutes les sessions
    await user.save();

    securityLog("ACCOUNT_DELETED", { userId: id });
    await sendNotification(originalEmail, "Votre compte a été supprimé", `<p>Bonjour ${escapeHtml(originalPrenom)},</p><p>Votre compte a bien été supprimé et vos données personnelles ont été effacées.</p><p>Si vous n'êtes pas à l'origine de cette action, contactez le support immédiatement.</p>`);
};

// ---------- Changement d'email ----------

// Étape 1 : mot de passe exigé (une session volée ne suffit pas pour détourner le
// compte), puis code envoyé à la NOUVELLE adresse pour prouver qu'on la possède.
export async function requestEmailChangeService(userId, newEmail, password) {
    const user = await findUserOrThrow(userId);
    await checkPasswordOrThrow(user, password);

    if (newEmail === user.email) {
        throw httpError(400, "La nouvelle adresse est identique à l'actuelle.");
    };

    // Adresse déjà prise : on sort sans rien dire, pour ne pas révéler qu'un
    // compte existe avec cet email (la réponse est identique).
    const taken = await User.exists({ email: newEmail });
    if (taken) {
        securityLog("EMAIL_CHANGE_TO_TAKEN_ADDRESS", { userId: String(user._id) });
        return;
    };

    const otp = generateOtp();
    user.pendingEmail = newEmail;
    user.emailChangeOtp = await hashOtp(otp);
    user.emailChangeOtpExpires = getOtpExpiry();
    user.emailChangeOtpAttempts = 0;
    await user.save();

    await sendEmail(newEmail, "Confirmez votre nouvelle adresse email", `<p>Bonjour ${escapeHtml(user.prenom)},</p><p>Votre code de confirmation est : <strong>${otp}</strong></p><p>Ce code expire dans 10 minutes. Si vous n'êtes pas à l'origine de cette demande, ignorez cet email.</p>`);
};

// Étape 2 : le code reçu sur la nouvelle adresse applique le changement.
// L'ancienne adresse est prévenue et toutes les autres sessions sont déconnectées.
export async function confirmEmailChangeService(userId, otp) {
    const user = await findUserOrThrow(userId);
    if (!user.pendingEmail) {
        throw httpError(400, "Code invalide ou expiré.");
    };

    await verifyOtpOrThrow(user, "emailChange", otp);

    const oldEmail = user.email;
    user.email = user.pendingEmail;
    user.emailVerified = true;
    user.pendingEmail = null;
    user.tokenVersion += 1;
    // Si l'adresse a été prise entre-temps, l'index unique lève 11000 → 409.
    await user.save();

    securityLog("EMAIL_CHANGED", { userId: String(user._id) });
    await sendNotification(oldEmail, "Votre adresse email a été modifiée", `<p>Bonjour ${escapeHtml(user.prenom)},</p><p>L'adresse email de votre compte vient d'être remplacée par <strong>${escapeHtml(user.email)}</strong>. Cette adresse-ci ne recevra plus nos emails.</p><p>Si vous n'êtes pas à l'origine de ce changement, contactez le support immédiatement.</p>`);

    return { user: renderUser(user), token: generateAccessToken(user) };
};
