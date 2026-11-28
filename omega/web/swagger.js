// Panel de la API de OMEGA con Swagger UI oficial (omega/web/vendor/swagger-ui), en solo lectura.
window.addEventListener("load", () => {
  window.SwaggerUIBundle({
    url: "/api/openapi.json",
    dom_id: "#swagger",
    // Solo lectura: sin «Try it out» para ningún método.
    supportedSubmitMethods: [],
    tryItOutEnabled: false,
    // Sin el validador externo (validator.swagger.io): la especificación no sale de OMEGA.
    validatorUrl: null,
    // Ignorar ?url= y ?configUrl= de la dirección: solo se muestra la especificación del Core.
    queryConfigEnabled: false,
    deepLinking: false,
    docExpansion: "none",
    defaultModelsExpandDepth: -1,
  });
});
