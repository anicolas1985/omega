// Seguro: el servicio convierte a entero antes de consultar
const express = require('express');
const servicio = require('./servicio');

const router = express.Router();

router.get('/cuentas/s2', (req, res) => {
  const id = req.query.id;
  res.json(servicio.buscar(id));
});

module.exports = router;
