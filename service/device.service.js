import crypto from "crypto";
import User from "../model/user.model.js";
import escapeHtml from "../utils/escapehtml.js";
import securityLog from "../utils/securityLog.js";
import { sendNotification } from "../config/email.js";

// Nombre d'appareils mémorisés par compte (les plus récents).
const MAX_KNOWN_DEVICES = 10;
const DEVICE_ID_REGEX = /^[a-f0-9]{64}$/;
const USER_AGENT_MAX_LENGTH = 300;

// Seul le hash de l'identifiant est stocké : une fuite de la base ne permet pas
// de se faire passer pour un appareil connu.
function hashDeviceId(deviceId) {
    return crypto.createHash("sha256").update(deviceId).digest("hex");
};

// Enregistre une connexion réussie et renvoie l'identifiant d'appareil à placer
// dans le cookie device_id. Si l'appareil est inconnu (et que le compte en a
// déjà d'autres), le titulaire est prévenu par email.
// `alertOnNewDevice: false` pour la toute première connexion (vérification de l'email).
export async function registerLoginDevice(user, { deviceId, ip, userAgent }, { alertOnNewDevice = true } = {}) {
    const isValidId = typeof deviceId === "string" && DEVICE_ID_REGEX.test(deviceId);
    const id = isValidId ? deviceId : crypto.randomBytes(32).toString("hex");
    const idHash = hashDeviceId(id);
    const ua = typeof userAgent === "string" ? userAgent.slice(0, USER_AGENT_MAX_LENGTH) : null;
    const now = new Date();

    const devices = user.knownDevices || [];
    const isKnown = devices.some((device) => device.idHash === idHash);

    // L'appareil courant passe en tête ; la liste reste triée du plus récent au plus ancien.
    const updatedDevices = [
        { idHash, lastSeenAt: now, lastIp: ip ?? null, userAgent: ua },
        ...devices.filter((device) => device.idHash !== idHash),
    ].slice(0, MAX_KNOWN_DEVICES);
    await User.updateOne({ _id: user._id }, { $set: { knownDevices: updatedDevices } });

    // Pas d'alerte pour le premier appareil d'un compte (rien à comparer).
    if (!isKnown && devices.length > 0 && alertOnNewDevice) {
        securityLog("NEW_DEVICE_LOGIN", { userId: String(user._id), ip });
        const date = now.toLocaleString("fr-FR", { timeZone: "Europe/Paris" });
        await sendNotification(user.email, "Nouvelle connexion à votre compte", `<p>Bonjour ${escapeHtml(user.prenom)},</p><p>Une connexion à votre compte vient d'avoir lieu depuis un appareil que nous ne connaissions pas :</p><ul><li>Date : ${escapeHtml(date)} (heure de Paris)</li><li>Adresse IP : ${escapeHtml(ip ?? "inconnue")}</li><li>Navigateur : ${escapeHtml(ua ?? "inconnu")}</li></ul><p><strong>Si c'était vous</strong>, vous pouvez ignorer cet email.</p><p><strong>Si ce n'était pas vous</strong>, changez immédiatement votre mot de passe : toutes les sessions ouvertes seront déconnectées.</p>`);
    };

    return id;
};
