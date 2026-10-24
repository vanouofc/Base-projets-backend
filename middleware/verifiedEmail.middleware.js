import User from "../model/user.model.js";

// À placer après requireAuth, qui remplit req.userId.
export const verifiedEmail = async (req, res, next) => {
  if (!req.userId) {
    return res.status(401).json({ message: "Non authentifié" });
  }

  try {
    const user = await User.findById(req.userId).select("emailVerified");
    if (!user) {
      return res.status(401).json({ message: "Utilisateur introuvable" });
    }

    if (!user.emailVerified) {
      return res.status(403).json({ message: "Veuillez vérifier votre adresse email pour accéder à cette ressource." });
    }

    next();
  } catch (err) {
    next(err);
  }
};
