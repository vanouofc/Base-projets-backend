import bcrypt from "bcryptjs";
import jwt from "jsonwebtoken";

const {JWT_SECRET, JWT_EXPIRES_IN} = process.env;
if(!JWT_SECRET || !JWT_EXPIRES_IN) {
    throw new Error("JWT_SECRET et JWT_EXPIRES_IN non définis.");
};

export async function hashPassword(password) {
    const salt = await bcrypt.genSalt(10);
    const hashedPassword = await bcrypt.hash(password, salt);
    return hashedPassword;
};

export async function comparePassword(password, hashedPassword) {
    const isMatch = await bcrypt.compare(password, hashedPassword);
    return isMatch;
};

// Deux types de jetons, séparés par l'audience : un jeton de l'un ne peut
// jamais être accepté à la place de l'autre.
const ACCESS_AUDIENCE = "access";
const MFA_AUDIENCE = "2fa";
const MFA_EXPIRES_IN = "10m"; // même durée que le code OTP
const ALGORITHM = "HS256";

// Payload minimal : l'id et la version des jetons, aucune donnée personnelle.
function tokenPayload(user) {
    return { sub: String(user._id), tv: user.tokenVersion };
};

export function generateAccessToken(user) {
    return jwt.sign(tokenPayload(user), JWT_SECRET, {
        expiresIn: JWT_EXPIRES_IN, audience: ACCESS_AUDIENCE, algorithm: ALGORITHM,
    });
};

export function verifyAccessToken(token) {
    return jwt.verify(token, JWT_SECRET, { audience: ACCESS_AUDIENCE, algorithms: [ALGORITHM] });
};

// Jeton intermédiaire délivré après un mot de passe correct quand le 2FA est
// activé : il prouve que l'étape du mot de passe a été franchie.
export function generateMfaToken(user) {
    return jwt.sign(tokenPayload(user), JWT_SECRET, {
        expiresIn: MFA_EXPIRES_IN, audience: MFA_AUDIENCE, algorithm: ALGORITHM,
    });
};

export function verifyMfaToken(token) {
    return jwt.verify(token, JWT_SECRET, { audience: MFA_AUDIENCE, algorithms: [ALGORITHM] });
};
