const repo = require('./repositorio');

function buscar(nombre) {
  const filtro = nombre.trim() + '%';
  return repo.porPrefijo(filtro);
}

module.exports = { buscar };
