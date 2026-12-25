const express = require('express');
const passport = require('passport');
const { expressjwt: jwt } = require('express-jwt');
const app = express();
const router = express.Router();

// ok: omega-auth-javascript-express-ruta-sin-autenticacion
app.get('/perfil', passport.authenticate('jwt', { session: false }), (req, res) => res.json(req.user));

// ok: omega-auth-javascript-express-ruta-sin-autenticacion
app.post('/pedidos', requireAuth, (req, res) => res.json({}));

// ok: omega-auth-javascript-express-ruta-sin-autenticacion
app.put('/pedidos/:id', express.json(), isAuthenticated, (req, res) => res.json({}));

// ok: omega-auth-javascript-express-ruta-sin-autenticacion
router.delete('/pedidos/:id', ensureLoggedIn(), (req, res) => res.sendStatus(204));

// ok: omega-auth-javascript-express-ruta-sin-autenticacion
router.patch('/pedidos/:id', jwt({ secret: 's', algorithms: ['HS256'] }), (req, res) => res.json({}));

// ok: omega-auth-javascript-express-ruta-sin-autenticacion
const x = cache.get('clave');

// ok: omega-auth-javascript-express-ruta-sin-autenticacion
const y = app.get('port');

// ok: omega-auth-javascript-express-ruta-sin-autenticacion
app.get('/metrics', security.isAdmin(), (req, res) => res.json({}));

// ok: omega-auth-javascript-express-ruta-sin-autenticacion
app.post('/rest/user/login', (req, res) => res.json({}));

// ok: omega-auth-javascript-express-ruta-sin-autenticacion
router.get('/health', (req, res) => res.sendStatus(200));

// ok: omega-auth-javascript-express-ruta-sin-autenticacion
app.get('/admin', security.isAdmin(), authorsController.list);

// ok: omega-auth-javascript-express-ruta-sin-autenticacion
app.get('/cuenta', express.json(), requireAuth, accountController.show);

// ok: omega-auth-javascript-express-ruta-sin-autenticacion
router.get('/articulos', auth.optional, async (req, res) => res.json([]));
