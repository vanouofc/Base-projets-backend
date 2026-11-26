// Erreur HTTP transmise au gestionnaire d'erreurs (middleware/errorhandler.js).
export default function httpError(statusCode, message) {
    const error = new Error(message);
    error.statusCode = statusCode;
    return error;
};
