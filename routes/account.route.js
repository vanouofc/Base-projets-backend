import { Router } from "express";
import {
    changePasswordController,
    requestEnable2faController,
    confirmEnable2faController,
    disable2faController,
    updateProfileController,
    deleteAccountController,
    requestEmailChangeController,
    confirmEmailChangeController,
} from "../controller/account.controller.js";
import { requireAuth } from "../middleware/auth.middleware.js";
import { signInLimiter, otpLimiter, emailLimiter } from "../middleware/rateLimiter.middleware.js";

const accountRouter = Router();

accountRouter.post('/change-password', signInLimiter, requireAuth, changePasswordController);
accountRouter.post('/2fa/enable', emailLimiter, requireAuth, requestEnable2faController);
accountRouter.post('/2fa/enable/confirm', otpLimiter, requireAuth, confirmEnable2faController);
accountRouter.post('/2fa/disable', signInLimiter, requireAuth, disable2faController);

accountRouter.patch('/profile', requireAuth, updateProfileController);
accountRouter.delete('/', signInLimiter, requireAuth, deleteAccountController);

accountRouter.post('/email/change', emailLimiter, requireAuth, requestEmailChangeController);
accountRouter.post('/email/change/confirm', otpLimiter, requireAuth, confirmEmailChangeController);

export default accountRouter;
