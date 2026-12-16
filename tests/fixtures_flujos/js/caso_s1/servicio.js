const repo = require('./repositorio');

function buscar(nombre) {
  return repo.porNombre(nombre);
}

module.exports = { buscar };
