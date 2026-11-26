import {
    signUpService,
    signInService,
    getSessionService,
    verifyEmailService,
    resendEmailOtpService,
    verify2faService,
    forgotPasswordService,
    resetPasswordService,
    logoutService,
} from "../service/auth.service.js";
import normalizeEmail from "../utils/normalizeemail.js";
import { MFA_COOKIE, DEVICE_COOKIE, setAccessCookie, clearAccessCookie, setMfaCookie, clearMfaCookie, setDeviceCookie } from "../utils/cookies.js";
import {
    isNonEmptyString,
    isValidName,
    isValidEmail,
    isValidPhone,
    isValidOtp,
    isStrongPassword,
} from "../utils/validators.js";

// Contexte de connexion transmis aux services (alerte nouvel appareil, logs).
function loginContext(req) {
    return { ip: req.ip, userAgent: req.get("user-agent"), deviceId: req.cookies?.[DEVICE_COOKIE] };
};

const INVALID_EMAIL = "Email invalide.";
const INVALID_OTP = "Le code doit être composé de 6 chiffres.";
const WEAK_PASSWORD = "Le mot de passe doit contenir au moins 8 caractères, dont une majuscule, une minuscule et un chiffre.";

export const signUpController = async (req, res, next) => {
    try {
        const {nom, prenom, email, password, phone} = req.body;

        if(!nom || !prenom || !email || !password || !phone) {
            return res.status(400).json({ message: "Tous les champs sont requis." });
        };
        if(!isValidName(nom) || !isValidName(prenom)) {
            return res.status(400).json({ message: "Le nom et le prénom doivent contenir entre 1 et 50 caractères." });
        };
        if(!isValidEmail(email)) {
            return res.status(400).json({ message: INVALID_EMAIL });
        };
        if(!isValidPhone(phone)) {
            return res.status(400).json({ message: "Numéro de téléphone invalide." });
        };
        if(!isStrongPassword(password)) {
            return res.status(400).json({ message: WEAK_PASSWORD });
        };

        const normalizedEmail = normalizeEmail(email);

        const {user} = await signUpService({nom: nom.trim(), prenom: prenom.trim(), normalizedEmail, password, phone: phone.trim()});
        if(!user) {
            return res.status(500).json({ message: "Erreur lors de la création de l'utilisateur." });
        };

        res.status(201).json({
            message: "Utilisateur créé avec succès. Un code de vérification a été envoyé par email.",
            user
        });
    } catch (error) {
        next(error);
    }
};

export const verifyEmailController = async (req, res, next) => {
    try {
        const { email, otp } = req.body;
        if(!email || !otp) {
            return res.status(400).json({ message: "Email et code sont requis." });
        };
        if(!isValidEmail(email)) {
            return res.status(400).json({ message: INVALID_EMAIL });
        };
        if(!isValidOtp(otp)) {
            return res.status(400).json({ message: INVALID_OTP });
        };

        const normalizedEmail = normalizeEmail(email);
        const { user, token, deviceId } = await verifyEmailService(normalizedEmail, otp, loginContext(req));
        setAccessCookie(res, token);
        setDeviceCookie(res, deviceId);

        res.status(200).json({
            message: "Email vérifié avec succès.",
            user
        });
    } catch (error) {
        next(error);
    }
};

export const resendEmailOtpController = async (req, res, next) => {
    try {
        const { email } = req.body;
        if(!email) {
            return res.status(400).json({ message: "Email requis." });
        };
        if(!isValidEmail(email)) {
            return res.status(400).json({ message: INVALID_EMAIL });
        };

        const normalizedEmail = normalizeEmail(email);
        await resendEmailOtpService(normalizedEmail);

        res.status(200).json({ message: "Si un compte non vérifié existe avec cet email, un nouveau code a été envoyé." });
    } catch (error) {
        next(error);
    }
};

export const signInController = async (req, res, next) => {
    try {
        const {email, password} = req.body;
        if(!email || !password) {
            return res.status(400).json({ message: "Email et mot de passe sont requis." });
        };
        if(!isValidEmail(email) || !isNonEmptyString(password)) {
            return res.status(400).json({ message: "Email ou mot de passe invalide." });
        };

        const normalizedEmail = normalizeEmail(email);
        const result = await signInService(normalizedEmail, password, loginContext(req));

        if (result.twoFactorRequired) {
            setMfaCookie(res, result.mfaToken);
            return res.status(200).json({
                message: "Un code de vérification a été envoyé par email.",
                twoFactorRequired: true
            });
        };

        setAccessCookie(res, result.token);
        setDeviceCookie(res, result.deviceId);
        res.status(200).json({
            message: "Connexion réussie.",
            user: result.user
        });
    } catch (error) {
        next(error);
    };
};

export const verify2faController = async (req, res, next) => {
    try {
        const mfaToken = req.cookies?.[MFA_COOKIE];
        if(!mfaToken) {
            return res.status(401).json({ message: "Vérification expirée ou invalide. Veuillez vous reconnecter." });
        };

        const { otp } = req.body;
        if(!otp) {
            return res.status(400).json({ message: "Code requis." });
        };
        if(!isValidOtp(otp)) {
            return res.status(400).json({ message: INVALID_OTP });
        };

        const { user, token, deviceId } = await verify2faService(mfaToken, otp, loginContext(req));
        clearMfaCookie(res);
        setAccessCookie(res, token);
        setDeviceCookie(res, deviceId);

        res.status(200).json({
            message: "Connexion réussie.",
            user
        });
    } catch (error) {
        next(error);
    }
};

export const forgotPasswordController = async (req, res, next) => {
    try {
        const { email } = req.body;
        if(!email) {
            return res.status(400).json({ message: "Email requis." });
        };
        if(!isValidEmail(email)) {
            return res.status(400).json({ message: INVALID_EMAIL });
        };

        const normalizedEmail = normalizeEmail(email);
        await forgotPasswordService(normalizedEmail);

        res.status(200).json({ message: "Si un compte existe avec cet email, un code de réinitialisation a été envoyé." });
    } catch (error) {
        next(error);
    }
};

export const resetPasswordController = async (req, res, next) => {
    try {
        const { email, otp, newPassword } = req.body;
        if(!email || !otp || !newPassword) {
            return res.status(400).json({ message: "Email, code et nouveau mot de passe sont requis." });
        };
        if(!isValidEmail(email)) {
            return res.status(400).json({ message: INVALID_EMAIL });
        };
        if(!isValidOtp(otp)) {
            return res.status(400).json({ message: INVALID_OTP });
        };
        if(!isStrongPassword(newPassword)) {
            return res.status(400).json({ message: WEAK_PASSWORD });
        };

        const normalizedEmail = normalizeEmail(email);
        await resetPasswordService(normalizedEmail, otp, newPassword);

        res.status(200).json({ message: "Mot de passe réinitialisé avec succès." });
    } catch (error) {
        next(error);
    }
};

export const getSessionController = async (req, res, next) => {
  try {
    const user = await getSessionService(req.userId); // rempli par requireAuth
    res.set("Cache-Control", "no-store");
    res.status(200).json({ user });
  } catch (err) {
    next(err);
  }
};

export const logoutController = async (req, res, next) => {
  try {
    await logoutService(req.userId); // rempli par requireAuth
    clearAccessCookie(res);
    res.status(200).json({ message: "Déconnexion réussie." });
  } catch (err) {
    next(err);
  }
};
