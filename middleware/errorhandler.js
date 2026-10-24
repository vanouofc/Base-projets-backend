
// Convertit les erreurs connues de Mongoose en erreurs HTTP avec un statusCode.
function normalizeError(err) {
  // Doublon sur un index unique (email, téléphone).
  if (err.code === 11000) {
    const field = Object.keys(err.keyValue || {})[0];
    const label = field === "phone" ? "ce numéro de téléphone" : "cet email";
    return { statusCode: 409, message: `Un compte existe déjà avec ${label}.` };
  }

  // Validation du schéma : on renvoie le premier message défini dans le modèle.
  if (err.name === "ValidationError") {
    const first = Object.values(err.errors)[0];
    return { statusCode: 400, message: first?.message || "Données invalides." };
  }

  // Identifiant MongoDB mal formé.
  if (err.name === "CastError") {
    return { statusCode: 400, message: "Identifiant invalide." };
  }

  // Corps de requête JSON mal formé (express.json).
  if (err.type === "entity.parse.failed") {
    return { statusCode: 400, message: "Corps de requête JSON invalide." };
  }

  return { statusCode: err.statusCode || 500, message: err.message };
};

export function errorHandler(err, req, res, next) {
  const { statusCode, message } = normalizeError(err);

  if (statusCode === 500) console.error(err); // on log les vraies erreurs

  res.status(statusCode).json({ message: statusCode === 500 ? "Erreur interne du serveur" : message });
};
