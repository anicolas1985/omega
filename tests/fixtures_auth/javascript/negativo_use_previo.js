const express = require('express');
const app = express();

app.use(requireAuth);

// ok: omega-auth-javascript-express-ruta-sin-autenticacion
app.get('/privado', (req, res) => res.json({}));

// ok: omega-auth-javascript-express-ruta-sin-autenticacion
app.post('/privado', (req, res) => res.json({}));
