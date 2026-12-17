def inseguro(clave, password):
    logger.info(f"clave={clave}")  # ESPERA banco.log-dato-sensible
    logging.warning("Intento de login con password %s", password)  # ESPERA banco.log-dato-sensible
    print(password)  # ESPERA banco.log-dato-sensible


def seguro(usuario):
    logger.info("clave rotada")
    print("Ingrese el PIN")
    logger.info(f"usuario={usuario}")
    login.registrar(usuario)
