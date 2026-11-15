class ErrorEscaner(Exception):
    """Base de los errores propios; la CLI los convierte en mensaje y código de salida."""


class ErrorConfiguracion(ErrorEscaner):
    pass


class ArchivoDemasiadoGrande(ErrorEscaner):
    pass


class RepoDemasiadoGrande(ErrorEscaner):
    pass


class SalidaIlegible(ErrorEscaner):
    pass
