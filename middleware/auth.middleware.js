
import { verifyAccessToken } from "../utils/TokenPassword.js";
import { ACCESS_COOKIE } from "../utils/cookies.js";
import User from "../model/user.model.js";

export async function requireAuth(req, res, next) {
  // 1-2. Récupérer le jeton dans le cookie httpOnly (posé à la connexion)
  const token = req.cookies?.[ACCESS_COOKIE];

  if (!token) {
    return res.status(401).json({ message: "Non authentifié" });
  }

  try {
    // 3. Vérifier et décoder
    const payload = verifyAccessToken(token);

    // 4. Rejeter si le token a été invalidé (logout ou changement de mot de passe
    //    depuis son émission incrémente tokenVersion côté utilisateur).
    const user = await User.findById(payload.sub).select("tokenVersion role");
    if (!user || user.tokenVersion !== payload.tv) {
      return res.status(401).json({ message: "Session expirée" });
    }

    // 5. Stocker l'id et le rôle pour la suite (le rôle est lu en base à chaque
    //    requête : un changement de rôle s'applique immédiatement).
    req.userId = payload.sub;
    req.userRole = user.role;
    next();
  } catch (err) {
    const message =
      err.name === "TokenExpiredError" ? "Session expirée" : "Token invalide";
    res.status(401).json({ message });
  }
};