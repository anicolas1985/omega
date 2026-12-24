import express, { Request, Response } from 'express';

const usuariosRouter = express.Router();

// ruleid: omega-auth-javascript-express-ruta-sin-autenticacion
usuariosRouter.put('/usuarios/:id', (req: Request, res: Response) => res.json({}));

// ruleid: omega-auth-javascript-express-ruta-sin-autenticacion
usuariosRouter.patch('/usuarios/:id', async (req: Request, res: Response) => { res.json({}); });

export default usuariosRouter;
