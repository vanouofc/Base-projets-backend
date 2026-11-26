// Journal des événements de sécurité : identifiants et IP uniquement,
// jamais d'email ni de mot de passe. Filtrable avec le préfixe [SECURITY].
export default function securityLog(event, details) {
    console.warn(`[SECURITY] ${new Date().toISOString()} ${event}`, JSON.stringify(details));
};
