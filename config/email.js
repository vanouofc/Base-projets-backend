import {Resend} from 'resend';

const Resend_API_KEY = process.env.RESEND_API_KEY;
if (!Resend_API_KEY) {
  throw new Error("RESEND_API_KEY n'est pas défini.");
};

const APP_NAME = process.env.APP_NAME;
const DOMAIN = process.env.DOMAIN;
if (!DOMAIN || !APP_NAME) {
  throw new Error("Le domaine et/ou le nom de l'application ne sont pas définis.");
};

const FROM = `${APP_NAME} <${DOMAIN}>`;

const resend = new Resend(Resend_API_KEY);

// Envoie un email et lève une erreur (statusCode 502) si l'envoi échoue.
// Resend ne lève pas d'exception en cas d'échec : il renvoie { data, error }.
export async function sendEmail(to, subject, html) {
    let result;
    try {
        result = await resend.emails.send({ from: FROM, to, subject, html });
    } catch (cause) {
        result = { error: cause };
    };

    if (result?.error) {
        console.error("Erreur lors de l'envoi de l'e-mail :", result.error);
        const error = new Error("L'envoi de l'email a échoué. Veuillez réessayer plus tard.");
        error.statusCode = 502;
        throw error;
    };
};

// Pour les emails purement informatifs : un échec est journalisé mais
// ne doit pas faire échouer l'action déjà effectuée.
export async function sendNotification(to, subject, html) {
    try {
        await sendEmail(to, subject, html);
    } catch {
        // déjà journalisé par sendEmail
    };
};
