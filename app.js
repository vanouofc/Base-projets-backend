import express from "express";
import "dotenv/config";
import { MongoDB_Connection, MongoDB_Disconnection } from "./config/DB.js";
import cookieParser from "cookie-parser";
import helmet from "helmet";
import { corsMiddleware } from "./config/cors.js";
import { errorHandler } from "./middleware/errorhandler.js";
import authRouter from "./routes/auth.route.js";
import accountRouter from "./routes/account.route.js";
import adminRouter from "./routes/admin.route.js";

const app = express();
const PORT = process.env.PORT;

// Nombre de proxys de confiance devant l'application (Nginx, hébergeur...).
// Sans ça, derrière un proxy, req.ip est l'IP du proxy : tous les clients
// partageraient le même compteur de limitation. Ne jamais mettre `true` :
// n'importe quel client pourrait alors falsifier son IP via X-Forwarded-For.
const TRUST_PROXY = process.env.TRUST_PROXY?.trim();
if (TRUST_PROXY) {
    app.set("trust proxy", /^\d+$/.test(TRUST_PROXY) ? Number(TRUST_PROXY) : TRUST_PROXY);
};

// En-têtes de sécurité HTTP (HSTS, nosniff, retrait de X-Powered-By, etc.).
app.use(helmet());
app.use(corsMiddleware);
app.use(express.json());
app.use(cookieParser());
app.get('/', (req, res) => {
    res.send('Hello World from Express.js');
});

app.use('/api/auth', authRouter);
app.use('/api/account', accountRouter);
app.use('/api/admin', adminRouter);

app.use((req, res, next) => {
    res.status(404).json({ error: "Route non trouvée" });
});

app.use(errorHandler);


async function startServer() {
    try {
        await MongoDB_Connection();

        const server = app.listen(PORT, (error) => {
            if (error) {
                console.error("Erreur lors du démarrage du serveur : ", error);
                process.exit(1);
            };

            console.log(`Serveur démarré sur http://127.0.0.1:${PORT}`);
        });

        const shutdown = async (signal) => {
            console.log(`Signal ${signal} reçu. Arrêt du serveur...`);
            await MongoDB_Disconnection();
            server.close(() => {
                console.log("Serveur arrêté.");
                process.exit(0);
            });
        };
        process.on('SIGINT', () => shutdown('SIGINT'));
        process.on('SIGTERM', () => shutdown('SIGTERM'));

    } catch (error) {
        console.error("Erreur lors du démarrage du serveur:", error);
        process.exit(1); // Arrête le processus avec un code d'erreur
    }
};

startServer();
