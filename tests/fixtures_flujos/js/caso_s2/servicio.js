const repo = require('./repositorio');

function buscar(id) {
  const numero = parseInt(id, 10);
  return repo.porId(numero);
}

module.exports = { buscar };
