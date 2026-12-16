// Dos niveles de servicio entre el controlador y el repositorio
const express = require('express');
const servicio = require('./servicio');

const router = express.Router();

router.get('/cuentas/v3', (req, res) => {
  const nombre = req.query.nombre;
  res.json(servicio.buscar(nombre));
});

module.exports = router;
