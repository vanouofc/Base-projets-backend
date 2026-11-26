import { rateLimit } from "express-rate-limit";

const FIFTEEN_MINUTES = 15 * 60 * 1000;

function createLimiter(limit, message) {
    return rateLimit({
        windowMs: FIFTEEN_MINUTES,
        limit,
        standardHeaders: "draft-8",
        legacyHeaders: false,
        message: { message },
    });
};

// Connexion par mot de passe : limite le brute force.
export const signInLimiter = createLimiter(
    10,
    "Trop de tentatives de connexion. Réessayez dans 15 minutes."
);

// Vérification des codes (email, 2FA, réinitialisation).
export const otpLimiter = createLimiter(
    10,
    "Trop de tentatives de vérification. Réessayez dans 15 minutes."
);

// Routes qui envoient un email : limite le spam.
export const emailLimiter = createLimiter(
    10,
    "Trop de demandes d'envoi d'email. Réessayez dans 15 minutes."
);
