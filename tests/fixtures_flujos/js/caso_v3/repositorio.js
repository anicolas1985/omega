const db = require('../db');

function porNombre(nombre) {
  return db.query("SELECT * FROM cuentas WHERE nombre = '" + nombre + "'");
}

module.exports = { porNombre };
