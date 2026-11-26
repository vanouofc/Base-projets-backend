import jwt from "jsonwebtoken";

export const ACCESS_COOKIE = "access_token";
export const MFA_COOKIE = "mfa_token";
export const DEVICE_COOKIE = "device_id";

// Chemin restreint : le navigateur n'envoie le cookie 2FA qu'à cette route.
const MFA_COOKIE_PATH = "/api/auth/2fa/verify";
// Le cookie d'appareil ne sert qu'aux routes de connexion.
const DEVICE_COOKIE_PATH = "/api/auth";
const DEVICE_COOKIE_MAX_AGE_MS = 365 * 24 * 60 * 60 * 1000;

function baseOptions(path) {
    return {
        httpOnly: true,                                // illisible en JavaScript (XSS)
        secure: process.env.NODE_ENV === "production", // HTTPS uniquement en production
        sameSite: "strict",                            // jamais envoyé depuis un autre site (CSRF)
        path,
    };
};

// Le cookie expire exactement en même temps que le JWT qu'il contient.
function setTokenCookie(res, name, token, path) {
    const { exp } = jwt.decode(token);
    res.cookie(name, token, { ...baseOptions(path), expires: new Date(exp * 1000) });
};

export function setAccessCookie(res, token) {
    setTokenCookie(res, ACCESS_COOKIE, token, "/");
};

export function clearAccessCookie(res) {
    res.clearCookie(ACCESS_COOKIE, baseOptions("/"));
};

export function setMfaCookie(res, token) {
    setTokenCookie(res, MFA_COOKIE, token, MFA_COOKIE_PATH);
};

export function clearMfaCookie(res) {
    res.clearCookie(MFA_COOKIE, baseOptions(MFA_COOKIE_PATH));
};

// Identifiant aléatoire et durable de l'appareil (pas un JWT, aucune donnée dedans).
export function setDeviceCookie(res, deviceId) {
    res.cookie(DEVICE_COOKIE, deviceId, { ...baseOptions(DEVICE_COOKIE_PATH), maxAge: DEVICE_COOKIE_MAX_AGE_MS });
};

export function clearDeviceCookie(res) {
    res.clearCookie(DEVICE_COOKIE, baseOptions(DEVICE_COOKIE_PATH));
};
