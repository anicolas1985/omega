// Panel de la API de OMEGA con Swagger UI oficial (omega/web/vendor/swagger-ui), en solo lectura.
window.addEventListener("load", () => {
  const id = new URLSearchParams(location.search).get("evaluacion");
  if (id && !/^ev-[a-f0-9]{20}$/.test(id)) {
    document.getElementById("swagger").textContent = "Identificador de evaluación inválido";
    return;
  }
  const url = id ? "/api/evaluations/" + id + "/reports/tecnico?format=openapi" : "/api/openapi.json";
  if (id) document.querySelector(".omega-api span").textContent = "Contrato de evaluación · solo lectura";
  window.SwaggerUIBundle({
    url,
    requestInterceptor: request => {
      if (new URL(request.url, location.href).href !== new URL(url, location.href).href) {
        throw new Error("No se permiten referencias externas en el contrato");
      }
      return request;
    },
    dom_id: "#swagger",
    // Solo lectura: sin «Try it out» para ningún método.
    supportedSubmitMethods: [],
    tryItOutEnabled: false,
    // Sin el validador externo (validator.swagger.io): la especificación no sale de OMEGA.
    validatorUrl: null,
    // Ignorar ?url= y ?configUrl= de la dirección: solo se muestra la especificación del Core.
    queryConfigEnabled: false,
    deepLinking: false,
    docExpansion: id ? "list" : "none",
    defaultModelsExpandDepth: id ? 1 : -1,
    showExtensions: Boolean(id),
  });
});
