// Control: fuente y sumidero en la misma funcion. Todo motor deberia detectarlo.
const express = require('express');
const db = require('../db');

const router = express.Router();

router.get('/cuentas/v0', (req, res) => {
  const nombre = req.query.nombre;
  res.json(db.query("SELECT * FROM cuentas WHERE nombre = '" + nombre + "'"));
});

module.exports = router;
