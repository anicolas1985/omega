// Passthrough directo: parametro HTTP, servicio y repositorio con concatenacion
const express = require('express');
const servicio = require('./servicio');

const router = express.Router();

router.get('/cuentas/v1', (req, res) => {
  const nombre = req.query.nombre;
  res.json(servicio.buscar(nombre));
});

module.exports = router;
