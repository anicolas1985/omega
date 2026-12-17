function inseguro(token, user) {
  console.log("token:", token); // ESPERA banco.log-dato-sensible
  console.log(`usuario ${user.password}`); // ESPERA banco.log-dato-sensible
}

function seguro(user) {
  console.log("token emitido");
  console.log(`usuario ${user.id} autenticado`);
  login.validate(user);
}
