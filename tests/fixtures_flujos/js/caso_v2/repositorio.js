const db = require('../db');

function porPrefijo(prefijo) {
  return db.query(`SELECT * FROM cuentas WHERE nombre LIKE '${prefijo}'`);
}

module.exports = { porPrefijo };
