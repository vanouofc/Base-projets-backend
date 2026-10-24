import {Resend} from 'resend';
import dotenv from 'dotenv';

dotenv.config();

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

export async function sendEmail(to, subject, html) {
    try {
        await resend.emails.send({
            from: FROM,
            to: to,
            subject: subject,
            html: html
        });
    } catch (error) {
        console.error("Erreur lors de l'envoi de l'e-mail :", error);
    };
};