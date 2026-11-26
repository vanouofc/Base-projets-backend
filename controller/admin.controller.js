import { listUsersService, updateUserRoleService, ROLES } from "../service/admin.service.js";

const MAX_PAGE_SIZE = 100;
const DEFAULT_PAGE_SIZE = 20;

function toPositiveInt(value, fallback) {
    const number = Number(value);
    return Number.isInteger(number) && number > 0 ? number : fallback;
};

export const listUsersController = async (req, res, next) => {
    try {
        const page = toPositiveInt(req.query.page, 1);
        const limit = Math.min(toPositiveInt(req.query.limit, DEFAULT_PAGE_SIZE), MAX_PAGE_SIZE);
        res.set("Cache-Control", "no-store");
        res.status(200).json(await listUsersService({ page, limit }));
    } catch (error) {
        next(error);
    }
};

export const updateUserRoleController = async (req, res, next) => {
    try {
        const { role } = req.body;
        if (!ROLES.includes(role)) {
            return res.status(400).json({ message: `Rôle invalide. Valeurs possibles : ${ROLES.join(", ")}.` });
        };

        const user = await updateUserRoleService(req.userId, req.params.id, role);
        res.status(200).json({ message: "Rôle mis à jour.", user });
    } catch (error) {
        next(error);
    }
};
