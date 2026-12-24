import express from 'express';
import passport from 'passport';

export function rutas(app: express.Express) {
  const apiRouter = express.Router();
  apiRouter.use(passport.authenticate('jwt', { session: false }));

  // ok: omega-auth-javascript-express-ruta-sin-autenticacion
  apiRouter.get('/datos', (req, res) => res.json({}));

  // ok: omega-auth-javascript-express-ruta-sin-autenticacion
  apiRouter.put('/datos/:id', (req, res) => res.json({}));
}

export function rutasConPrefijo(app: express.Express) {
  app.use('/api', verifyToken);

  // ok: omega-auth-javascript-express-ruta-sin-autenticacion
  app.delete('/api/datos/:id', (req, res) => res.sendStatus(204));
}
