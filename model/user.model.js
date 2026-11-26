import mongoose from 'mongoose';

const userSchema = new mongoose.Schema({
    nom: {
        type: String,
        required: [true, "Le nom de l'utilisateur est requis."],
        trim: true,
    },
    prenom: {
        type: String,
        required: [true, "Le prénom de l'utilisateur est requis."],
        trim: true,
    },
    email: {
        type: String,
        required: [true, "L'email de l'utilisateur est requis."],
        unique: true,
        trim: true,
    },
    emailotp: {
        type: String,
        default: null,
        trim: true,
    },
    emailOtpExpires: {
        type: Date,
        default: null,
    },
    emailOtpAttempts: {
        type: Number,
        default: 0,
    },
    emailVerified: {
        type: Boolean,
        default: false,
    },
    password: {
        type: String,
        required: [true, "Le mot de passe de l'utilisateur est requis."],
    },
    phone: {
        type: String,
        required: [true, "Le numéro de téléphone de l'utilisateur est requis."],
        trim: true,
    },
    role: {
        type: String,
        enum: ['admin', 'user'],
        default: 'user',
    },
    a2fEnabled: {
        type: Boolean,
        default: false,
    },
    a2fotp: {
        type: String,
        default: null,
    },
    a2fOtpExpires: {
        type: Date,
        default: null,
    },
    a2fOtpAttempts: {
        type: Number,
        default: 0,
    },
    isActive: {
        type: Boolean,
        default: true,
    },
    deletedAt: {
        type: Date,
        default: null,
    },
    resetPasswordOtp: {
        type: String,
        default: null,
    },
    resetPasswordOtpExpires: {
        type: Date,
        default: null,
    },
    resetPasswordOtpAttempts: {
        type: Number,
        default: 0,
    },
    tokenVersion: {
        type: Number,
        default: 0,
    },
    failedLoginAttempts: {
        type: Number,
        default: 0,
    },
    lockUntil: {
        type: Date,
        default: null,
    },
    // Date de fin du verrou pour lequel l'alerte « mot de passe compromis » a été
    // envoyée : garantit un seul email par verrouillage.
    compromiseAlertLockUntil: {
        type: Date,
        default: null,
    },
    // Changement d'email en attente : la nouvelle adresse n'est appliquée
    // qu'après saisie du code envoyé à cette adresse.
    pendingEmail: {
        type: String,
        default: null,
        trim: true,
    },
    emailChangeOtp: {
        type: String,
        default: null,
    },
    emailChangeOtpExpires: {
        type: Date,
        default: null,
    },
    emailChangeOtpAttempts: {
        type: Number,
        default: 0,
    },
    // Appareils déjà utilisés pour se connecter (identifiant haché du cookie
    // device_id) : une connexion depuis un appareil inconnu déclenche une alerte.
    knownDevices: {
        type: [{
            _id: false,
            idHash: { type: String, required: true },
            lastSeenAt: { type: Date, required: true },
            lastIp: { type: String, default: null },
            userAgent: { type: String, default: null },
        }],
        default: [],
    },
}, {timestamps: true});

userSchema.pre('find', function() {
    this.where({ 
        isActive: true 
    })
});
userSchema.pre('findOne', function() {
    this.where({ 
        isActive: true,
    })
});


userSchema.index({ phone: 1 }, { unique: true });
userSchema.index({ nom: 1});

// Suppression automatique des comptes jamais vérifiés 24 h après leur création :
// sans ça, n'importe qui pourrait réserver définitivement l'email ou le numéro
// de téléphone d'une autre personne. Les comptes vérifiés ne sont jamais concernés.
const UNVERIFIED_ACCOUNT_TTL_SECONDS = 24 * 60 * 60;
userSchema.index(
    { createdAt: 1 },
    { expireAfterSeconds: UNVERIFIED_ACCOUNT_TTL_SECONDS, partialFilterExpression: { emailVerified: false } }
);



const User = mongoose.model('User', userSchema);

export default User;