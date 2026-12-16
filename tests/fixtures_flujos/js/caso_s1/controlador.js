// Seguro: consulta parametrizada en el repositorio
const express = require('express');
const servicio = require('./servicio');

const router = express.Router();

router.get('/cuentas/s1', (req, res) => {
  const nombre = req.query.nombre;
  res.json(servicio.buscar(nombre));
});

module.exports = router;
