var builder = WebApplication.CreateBuilder(args);
builder.Services.AddAuthorizationBuilder().SetFallbackPolicy(new AuthorizationPolicyBuilder().RequireAuthenticatedUser().Build());
var app = builder.Build();

// ok: omega-auth-csharp-minimal-api-sin-autorizacion
app.MapDelete("/productos", () => "ok");

app.Run();
