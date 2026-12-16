const db = require('../db');

function porId(id) {
  return db.query('SELECT * FROM cuentas WHERE id = ' + id);
}

module.exports = { porId };
