import User from "../model/user.model.js";
import { renderUser } from "../utils/renderuser.js";
import httpError from "../utils/httpError.js";
import securityLog from "../utils/securityLog.js";

export const ROLES = ["admin", "user"];

// Liste paginée des comptes actifs, du plus récent au plus ancien.
export async function listUsersService({ page, limit }) {
    const [users, total] = await Promise.all([
        User.find().sort({ createdAt: -1 }).skip((page - 1) * limit).limit(limit),
        // countDocuments n'applique pas le hook pre('find') du modèle : filtre explicite.
        User.countDocuments({ isActive: true }),
    ]);
    return { users: users.map(renderUser), page, limit, total };
};

export async function updateUserRoleService(adminId, targetId, role) {
    // Empêche un admin de se rétrograder par erreur et de perdre l'accès.
    if (String(adminId) === String(targetId)) {
        throw httpError(400, "Vous ne pouvez pas modifier votre propre rôle.");
    };

    const user = await User.findById(targetId); // id mal formé → CastError → 400
    if (!user) {
        throw httpError(404, "Utilisateur introuvable.");
    };

    const previousRole = user.role;
    user.role = role;
    await user.save();

    securityLog("ROLE_CHANGED", { adminId: String(adminId), targetId: String(user._id), from: previousRole, to: role });
    return renderUser(user);
};
