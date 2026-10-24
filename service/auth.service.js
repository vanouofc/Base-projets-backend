import User from '../model/user.model.js';
import dotenv from 'dotenv';
import { hashPassword, comparePassword, generateToken } from "../utils/TokenPassword.js";
import { generateOtp, hashOtp, compareOtp, getOtpExpiry, isOtpExpired } from "../utils/otp.js";
import { renderUser } from "../utils/renderuser.js";
import escapeHtml from "../utils/escapehtml.js";
import { sendEmail } from "../config/email.js";

dotenv.config();

const MAX_OTP_ATTEMPTS = 3;

const OTP_FIELDS = {
    email: { code: "emailotp", expires: "emailOtpExpires", attempts: "emailOtpAttempts" },
    a2f: { code: "a2fotp", expires: "a2fOtpExpires", attempts: "a2fOtpAttempts" },
    resetPassword: { code: "resetPasswordOtp", expires: "resetPasswordOtpExpires", attempts: "resetPasswordOtpAttempts" },
};

// Vérifie un code OTP en comptant les essais. L'essai est compté en base de façon
// atomique AVANT la comparaison, pour que des requêtes parallèles ne puissent pas
// dépasser la limite. En cas de succès, le code est effacé sur `user` (à sauvegarder
// par l'appelant).
async function verifyOtpOrThrow(user, type, otp) {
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

    await sendEmail(newUser.email, "Vérifiez votre adresse email", `<p>Bonjour ${escapeHtml(newUser.prenom)},</p><p>Votre code de vérification est : <strong>${otp}</strong></p><p>Ce code expire dans 10 minutes.</p>`);

    const publicUser = await renderUser(newUser);
    return { user: publicUser };
};

export async function verifyEmailService (email, otp) {
    const user = await User.findOne({ email });
    if (!user) {
        const error = new Error("Utilisateur introuvable.");
        error.statusCode = 404;
        throw error;
    };

    if (user.emailVerified) {
        const error = new Error("Cet email est déjà vérifié.");
        error.statusCode = 400;
        throw error;
    };

    await verifyOtpOrThrow(user, "email", otp);

    user.emailVerified = true;
    await user.save();

    await sendEmail(user.email, "Bienvenue sur notre application", `<p>Bonjour ${escapeHtml(user.prenom)},</p><p>Votre email a été vérifié avec succès. Nous sommes ravis de vous compter dans notre communauté.</p>`);

    const publicUser = await renderUser(user);
    const token = await generateToken({ publicUser, tokenVersion: user.tokenVersion });

    return { user: publicUser, token };
};

export async function resendEmailOtpService (email) {
    const user = await User.findOne({ email });
    if (!user) {
        const error = new Error("Utilisateur introuvable.");
        error.statusCode = 404;
        throw error;
    };

    if (user.emailVerified) {
        const error = new Error("Cet email est déjà vérifié.");
        error.statusCode = 400;
        throw error;
    };

    const otp = generateOtp();
    user.emailotp = await hashOtp(otp);
    user.emailOtpExpires = getOtpExpiry();
    user.emailOtpAttempts = 0;
    await user.save();

    await sendEmail(user.email, "Vérifiez votre adresse email", `<p>Votre nouveau code de vérification est : <strong>${otp}</strong></p><p>Ce code expire dans 10 minutes.</p>`);
};

export async function signInService (email, password) {
    const user = await User.findOne({ email });
    // Même message que l'email existe ou non, pour éviter l'énumération de comptes.
    if (!user || !(await comparePassword(password, user.password))) {
        const error = new Error("Email ou mot de passe incorrect.");
        error.statusCode = 401;
        throw error;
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

        return { twoFactorRequired: true, email: user.email };
    };

    const publicUser = await renderUser(user);
    const token = await generateToken({ publicUser, tokenVersion: user.tokenVersion });

    return { user: publicUser, token };
};

export async function verify2faService (email, otp) {
    const user = await User.findOne({ email });
    if (!user) {
        const error = new Error("Utilisateur introuvable.");
        error.statusCode = 404;
        throw error;
    };

    if (!user.a2fEnabled) {
        const error = new Error("Le 2FA n'est pas activé pour ce compte.");
        error.statusCode = 400;
        throw error;
    };

    await verifyOtpOrThrow(user, "a2f", otp);
    await user.save();

    const publicUser = await renderUser(user);
    const token = await generateToken({ publicUser, tokenVersion: user.tokenVersion });

    return { user: publicUser, token };
};

export async function requestEnable2faService (userId) {
    const user = await User.findById(userId);
    if (!user) {
        const error = new Error("Utilisateur introuvable.");
        error.statusCode = 404;
        throw error;
    };

    if (user.a2fEnabled) {
        const error = new Error("Le 2FA est déjà activé.");
        error.statusCode = 400;
        throw error;
    };

    const otp = generateOtp();
    user.a2fotp = await hashOtp(otp);
    user.a2fOtpExpires = getOtpExpiry();
    user.a2fOtpAttempts = 0;
    await user.save();

    await sendEmail(user.email, "Activation du 2FA", `<p>Votre code d'activation du 2FA est : <strong>${otp}</strong></p><p>Ce code expire dans 10 minutes.</p>`);
};

export async function confirmEnable2faService (userId, otp) {
    const user = await User.findById(userId);
    if (!user) {
        const error = new Error("Utilisateur introuvable.");
        error.statusCode = 404;
        throw error;
    };

    await verifyOtpOrThrow(user, "a2f", otp);

    user.a2fEnabled = true;
    await user.save();

    await sendEmail(user.email, "2FA activé", `<p>Bonjour ${escapeHtml(user.prenom)},</p><p>Le 2FA a été activé avec succès sur votre compte. Si vous n'êtes pas à l'origine de cette action, contactez le support immédiatement.</p>`);

    return renderUser(user);
};

export async function disable2faService (userId, password) {
    const user = await User.findById(userId);
    if (!user) {
        const error = new Error("Utilisateur introuvable.");
        error.statusCode = 404;
        throw error;
    };

    const isMatch = await comparePassword(password, user.password);
    if (!isMatch) {
        const error = new Error("Mot de passe incorrect.");
        error.statusCode = 401;
        throw error;
    };

    user.a2fEnabled = false;
    user.a2fotp = null;
    user.a2fOtpExpires = null;
    user.a2fOtpAttempts = 0;
    await user.save();

    await sendEmail(user.email, "2FA désactivé", `<p>Bonjour ${escapeHtml(user.prenom)},</p><p>Le 2FA a été désactivé sur votre compte. Si vous n'êtes pas à l'origine de cette action, contactez le support immédiatement.</p>`);

    return renderUser(user);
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

    await sendEmail(user.email, "Réinitialisation de mot de passe", `<p>Votre code de réinitialisation est : <strong>${otp}</strong></p><p>Ce code expire dans 10 minutes. Si vous n'êtes pas à l'origine de cette demande, ignorez cet email.</p>`);
};

export async function resetPasswordService (email, otp, newPassword) {
    const user = await User.findOne({ email });
    if (!user) {
        // Même message que pour un code invalide, pour éviter l'énumération de comptes.
        const error = new Error("Code invalide ou expiré.");
        error.statusCode = 400;
        throw error;
    };

    await verifyOtpOrThrow(user, "resetPassword", otp);

    user.password = await hashPassword(newPassword);
    user.tokenVersion += 1; // invalide toutes les sessions ouvertes avec l'ancien mot de passe
    await user.save();

    await sendEmail(user.email, "Mot de passe modifié", `<p>Bonjour ${escapeHtml(user.prenom)},</p><p>Votre mot de passe vient d'être modifié. Si vous n'êtes pas à l'origine de cette action, contactez le support immédiatement.</p>`);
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
