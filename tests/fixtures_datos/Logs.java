class Logs {
  void inseguro(String password, String token, User u) {
    logger.info("Login {}", password); // ESPERA banco.log-dato-sensible
    log.debug("pwd=" + password); // ESPERA banco.log-dato-sensible
    System.out.println(token); // ESPERA banco.log-dato-sensible
    logger.warn("token invalido para " + u.getToken()); // ESPERA banco.log-dato-sensible
    logger.info("tarjeta " + u.getCardNumber()); // ESPERA banco.log-dato-sensible
  }

  void seguro(String token, User u) {
    logger.info("token validado");
    log.warn("password policy ok");
    logger.error("No se pudo renovar la clave del usuario");
    login.validate(token);
    logistics.enviar(token);
    System.out.println("Ingrese su PIN");
    logger.info("Usuario {} autenticado", u.getId());
  }
}
