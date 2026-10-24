const EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const OTP_REGEX = /^\d{6}$/;
const PHONE_REGEX = /^\+?[0-9\s.-]{6,20}$/;

const NAME_MAX_LENGTH = 50;
const EMAIL_MAX_LENGTH = 254;
const PASSWORD_MIN_LENGTH = 8;
// bcrypt ignore tout ce qui dépasse 72 octets.
const PASSWORD_MAX_LENGTH = 72;

export function isNonEmptyString(value) {
    return typeof value === "string" && value.trim().length > 0;
};

export function isValidName(value) {
    return isNonEmptyString(value) && value.trim().length <= NAME_MAX_LENGTH;
};

export function isValidEmail(value) {
    return isNonEmptyString(value)
        && value.trim().length <= EMAIL_MAX_LENGTH
        && EMAIL_REGEX.test(value.trim());
};

export function isValidPhone(value) {
    return isNonEmptyString(value) && PHONE_REGEX.test(value.trim());
};

export function isValidOtp(value) {
    return typeof value === "string" && OTP_REGEX.test(value);
};

// Au moins 8 caractères, avec une majuscule, une minuscule et un chiffre.
export function isStrongPassword(value) {
    return typeof value === "string"
        && value.length >= PASSWORD_MIN_LENGTH
        && Buffer.byteLength(value, "utf8") <= PASSWORD_MAX_LENGTH
        && /[a-z]/.test(value)
        && /[A-Z]/.test(value)
        && /[0-9]/.test(value);
};
