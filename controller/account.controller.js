import {
    changePasswordService,
    requestEnable2faService,
    confirmEnable2faService,
    disable2faService,
    updateProfileService,
    deleteAccountService,
    requestEmailChangeService,
    confirmEmailChangeService,
} from "../service/account.service.js";
import normalizeEmail from "../utils/normalizeemail.js";
import { setAccessCookie, clearAccessCookie, clearDeviceCookie } from "../utils/cookies.js";
import { isNonEmptyString, isValidName, isValidEmail, isValidPhone, isValidOtp, isStrongPassword } from "../utils/validators.js";

const WEAK_PASSWORD = "Le mot de passe doit contenir au moins 8 caractères, dont une majuscule, une minuscule et un chiffre.";

export const changePasswordController = async (req, res, next) => {
    try {
        const { currentPassword, newPassword } = req.body;
        if(!currentPassword || !newPassword) {
            return res.status(400).json({ message: "Mot de passe actuel et nouveau mot de passe sont requis." });
        };
        if(!isNonEmptyString(currentPassword)) {
            return res.status(400).json({ message: "Mot de passe actuel invalide." });
        };
        if(!isStrongPassword(newPassword)) {
            return res.status(400).json({ message: WEAK_PASSWORD });
        };

        const { user, token } = await changePasswordService(req.userId, currentPassword, newPassword);
        setAccessCookie(res, token);

        res.status(200).json({
            message: "Mot de passe modifié avec succès. Vos autres sessions ont été déconnectées.",
            user
        });
    } catch (error) {
        next(error);
    }
};

export const updateProfileController = async (req, res, next) => {
    try {
        const { nom, prenom, phone } = req.body;
        if (nom === undefined && prenom === undefined && phone === undefined) {
            return res.status(400).json({ message: "Aucune modification fournie (nom, prenom ou phone)." });
        };
        if ((nom !== undefined && !isValidName(nom)) || (prenom !== undefined && !isValidName(prenom))) {
            return res.status(400).json({ message: "Le nom et le prénom doivent contenir entre 1 et 50 caractères." });
        };
        if (phone !== undefined && !isValidPhone(phone)) {
            return res.status(400).json({ message: "Numéro de téléphone invalide." });
        };

        const user = await updateProfileService(req.userId, {
            nom: nom?.trim(),
            prenom: prenom?.trim(),
            phone: phone?.trim(),
        });
        res.status(200).json({ message: "Profil mis à jour.", user });
    } catch (error) {
        next(error);
    }
};

export const deleteAccountController = async (req, res, next) => {
    try {
        const { password } = req.body ?? {};
        if (!isNonEmptyString(password)) {
            return res.status(400).json({ message: "Mot de passe requis pour supprimer le compte." });
        };

        await deleteAccountService(req.userId, password);
        clearAccessCookie(res);
        clearDeviceCookie(res);
        res.status(200).json({ message: "Compte supprimé." });
    } catch (error) {
        next(error);
    }
};

export const requestEmailChangeController = async (req, res, next) => {
    try {
        const { newEmail, password } = req.body;
        if (!newEmail || !password) {
            return res.status(400).json({ message: "Nouvel email et mot de passe sont requis." });
        };
        if (!isValidEmail(newEmail)) {
            return res.status(400).json({ message: "Email invalide." });
        };
        if (!isNonEmptyString(password)) {
            return res.status(400).json({ message: "Mot de passe invalide." });
        };

        await requestEmailChangeService(req.userId, normalizeEmail(newEmail), password);
        res.status(200).json({ message: "Si cette adresse est disponible, un code de confirmation y a été envoyé." });
    } catch (error) {
        next(error);
    }
};

export const confirmEmailChangeController = async (req, res, next) => {
    try {
        const { otp } = req.body;
        if (!isValidOtp(otp)) {
            return res.status(400).json({ message: "Le code doit être composé de 6 chiffres." });
        };

        const { user, token } = await confirmEmailChangeService(req.userId, otp);
        setAccessCookie(res, token); // les autres sessions sont déconnectées, pas celle-ci
        res.status(200).json({ message: "Adresse email modifiée. Vos autres sessions ont été déconnectées.", user });
    } catch (error) {
        next(error);
    }
};

export const requestEnable2faController = async (req, res, next) => {
    try {
        await requestEnable2faService(req.userId);
        res.status(200).json({ message: "Un code d'activation a été envoyé par email." });
    } catch (error) {
        next(error);
    }
};

export const confirmEnable2faController = async (req, res, next) => {
    try {
        const { otp } = req.body;
        if(!otp) {
            return res.status(400).json({ message: "Code requis." });
        };
        if(!isValidOtp(otp)) {
            return res.status(400).json({ message: "Le code doit être composé de 6 chiffres." });
        };

        const user = await confirmEnable2faService(req.userId, otp);
        res.status(200).json({ message: "2FA activé avec succès.", user });
    } catch (error) {
        next(error);
    }
};

export const disable2faController = async (req, res, next) => {
    try {
        const { password } = req.body;
        if(!password) {
            return res.status(400).json({ message: "Mot de passe requis." });
        };
        if(!isNonEmptyString(password)) {
            return res.status(400).json({ message: "Mot de passe invalide." });
        };

        const user = await disable2faService(req.userId, password);
        res.status(200).json({ message: "2FA désactivé avec succès.", user });
    } catch (error) {
        next(error);
    }
};
