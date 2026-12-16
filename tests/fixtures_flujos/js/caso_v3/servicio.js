const repo = require('./repositorio');

function interno(valor) {
  return repo.porNombre(valor);
}

function buscar(nombre) {
  return interno(nombre);
}

module.exports = { buscar };
