// El servicio transforma el valor (trim y armado) pero no lo sanea
const express = require('express');
const servicio = require('./servicio');

const router = express.Router();

router.get('/cuentas/v2', (req, res) => {
  const nombre = req.query.nombre;
  res.json(servicio.buscar(nombre));
});

module.exports = router;
