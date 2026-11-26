import mongoose from "mongoose";

const DB_URL = process.env.MONGODB_URL;

export async function MongoDB_Connection() {
    try {
        console.log("Tentative de connexion à MongoDB...");
        await mongoose.connect(DB_URL);
        console.log("Connexion reussie à MongoDB.");
    } catch(error) {
        console.error("Erreur lors de la connexion à MongoDB : ", error);
        throw error; // Propagation de l'erreur pour la gestion dans app.js
    };
};

export async function MongoDB_Disconnection() {
    try {
        console.log("Tentative de déconnexion de MongoDB...");
        await mongoose.connection.close();
        console.log("Déconnexion réussie de MongoDB.");
    } catch(error) {
        console.log("Erreur lors de la déconnexion de MongoDB : ", error);
    };
};

export async function Postgres_Connection(params) {
    
};