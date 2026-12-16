// Seguro: el valor que llega al repositorio es constante, no viene del usuario
const express = require('express');
const servicio = require('./servicio');

const router = express.Router();

router.get('/cuentas/s3', (req, res) => {
  const nombre = req.query.nombre;
  res.json(servicio.buscar(nombre));
});

module.exports = router;
