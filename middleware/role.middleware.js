import securityLog from "../utils/securityLog.js";

// À placer après requireAuth, qui remplit req.userId et req.userRole.
// Exemple : router.get("/stats", requireAuth, requireRole("admin"), controller)
export function requireRole(...allowedRoles) {
    return (req, res, next) => {
        if (!req.userId) {
            return res.status(401).json({ message: "Non authentifié" });
        };
        if (!allowedRoles.includes(req.userRole)) {
            securityLog("ACCESS_DENIED", { userId: req.userId, role: req.userRole, path: req.originalUrl, ip: req.ip });
            return res.status(403).json({ message: "Accès refusé." });
        };
        next();
    };
};
