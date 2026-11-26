import cors from "cors";

// Origines autorisées, séparées par des virgules dans FRONTEND_URL
// (ex. "https://app.mondomaine.com,http://localhost:5173").
// Non défini : aucune origine externe n'est autorisée (même origine uniquement).
const allowedOrigins = (process.env.FRONTEND_URL || "")
    .split(",")
    .map((origin) => origin.trim().replace(/\/+$/, ""))
    .filter(Boolean);

export const corsMiddleware = cors({
    origin: allowedOrigins,
    credentials: true, // indispensable pour que le navigateur envoie et accepte les cookies
    methods: ["GET", "POST", "PATCH", "DELETE"],
    allowedHeaders: ["Content-Type"],
    maxAge: 600, // met en cache la requête préliminaire (OPTIONS) 10 minutes
});
