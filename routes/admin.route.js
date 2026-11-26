import { Router } from "express";
import { listUsersController, updateUserRoleController } from "../controller/admin.controller.js";
import { requireAuth } from "../middleware/auth.middleware.js";
import { requireRole } from "../middleware/role.middleware.js";

const adminRouter = Router();

// Toutes les routes de ce routeur sont réservées aux administrateurs.
adminRouter.use(requireAuth, requireRole("admin"));

adminRouter.get('/users', listUsersController);
adminRouter.patch('/users/:id/role', updateUserRoleController);

export default adminRouter;
