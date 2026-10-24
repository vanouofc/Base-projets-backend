import { Router } from "express";
import {
    signUpController,
    signInController,
    getSessionController,
    verifyEmailController,
    resendEmailOtpController,
    verify2faController,
    requestEnable2faController,
    confirmEnable2faController,
    disable2faController,
    forgotPasswordController,
    resetPasswordController,
    logoutController,
} from "../controller/auth.controller.js";
import { requireAuth } from "../middleware/auth.middleware.js";
import { signInLimiter, otpLimiter, emailLimiter } from "../middleware/rateLimiter.middleware.js";

const authRouter = Router();

authRouter.post('/signup', emailLimiter, signUpController);
authRouter.post('/verify-email', otpLimiter, verifyEmailController);
authRouter.post('/resend-email-otp', emailLimiter, resendEmailOtpController);

authRouter.post('/signin', signInLimiter, signInController);
authRouter.post('/2fa/verify', otpLimiter, verify2faController);

authRouter.post('/2fa/enable', emailLimiter, requireAuth, requestEnable2faController);
authRouter.post('/2fa/enable/confirm', otpLimiter, requireAuth, confirmEnable2faController);
authRouter.post('/2fa/disable', signInLimiter, requireAuth, disable2faController);

authRouter.post('/forgot-password', emailLimiter, forgotPasswordController);
authRouter.post('/reset-password', otpLimiter, resetPasswordController);

authRouter.get('/session', requireAuth, getSessionController);
authRouter.post('/logout', requireAuth, logoutController);

export default authRouter;