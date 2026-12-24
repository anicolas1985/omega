const express = require('express');
const app = express();
const router = express.Router();

// ruleid: omega-auth-javascript-express-ruta-sin-autenticacion
app.get('/productos', (req, res) => res.json([]));

// ruleid: omega-auth-javascript-express-ruta-sin-autenticacion
app.post('/productos', express.json(), (req, res) => res.json(req.body));

// ruleid: omega-auth-javascript-express-ruta-sin-autenticacion
router.delete('/productos/:id', (req, res) => res.sendStatus(204));

module.exports = router;

// ruleid: omega-auth-javascript-express-ruta-sin-autenticacion
app.get('/metrics', (req, res) => res.json({}));

// ruleid: omega-auth-javascript-express-ruta-sin-autenticacion
app.get('/sesion', (req, res) => res.json(req.session.data));

// ruleid: omega-auth-javascript-express-ruta-sin-autenticacion
app.get('/autores', authorsController.list);

// ruleid: omega-auth-javascript-express-ruta-sin-autenticacion
app.get('/roles', express.json(), (req, res) => { const role = req.body.role; res.json({ role }); });
