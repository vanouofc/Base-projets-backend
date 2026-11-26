// Donne le rôle admin à un compte existant (pour créer le premier administrateur).
// Usage : npm run make-admin -- email@exemple.com
import "dotenv/config";
import mongoose from "mongoose";
import User from "../model/user.model.js";
import normalizeEmail from "../utils/normalizeemail.js";

const email = normalizeEmail(process.argv[2]);
if (!email) {
    console.error("Usage : npm run make-admin -- email@exemple.com");
    process.exit(1);
};

try {
    await mongoose.connect(process.env.MONGODB_URL);
    const user = await User.findOneAndUpdate({ email }, { $set: { role: "admin" } }, { returnDocument: "after" });
    if (!user) {
        console.error(`Aucun compte actif avec l'email ${email}.`);
        process.exitCode = 1;
    } else {
        console.log(`${email} est maintenant administrateur.`);
    };
} finally {
    await mongoose.disconnect();
};
