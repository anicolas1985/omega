function calculo() {
  return eval("1 + 1");
}

function peligroso(req) {
  return eval(req.query.x); // ESPERA omega-poc-javascript-eval
}
