const repo = require('./repositorio');

function buscar(nombre) {
  return repo.porNombre('admin');
}

module.exports = { buscar };
