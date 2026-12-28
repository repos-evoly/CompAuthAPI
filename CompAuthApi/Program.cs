using CompAuthApi.Core.Startup;
using CompAuthApi.Data.Seeding;
using CompAuthApi.Extensions;



var builder = WebApplication.CreateBuilder(args);
builder.Configuration.AddServiceTokenEnvironmentAliases();
builder.RegisterServices();
builder.Logging.ClearProviders();
builder.Host.ConfigureSerilog();

var app = builder.Build();

var env = app.Services.GetRequiredService<IHostEnvironment>();
Console.WriteLine($"Environment: {env.EnvironmentName}");

// to run data seeding use on terminal the command "dotnet run seeddata"
if (args.Length == 1 && args[0].ToLower() == "seeddata") SeedData(app);

app.ConfigureSwagger();
app.ConfigureExceptionHandler();
app.ConfigureStaticFiles();

app.UseCors("AllowSpecificOrigins");
app.Use(AuditOrigin.Capture);
app.Use(SecurityAudit.Record);
app.Use(async (context, next) =>
{
    // Buffer before minimal APIs deserialize refresh and sign-in JSON.
    if (context.Request.Headers.ContainsKey("X-CG-Relay")) context.Request.EnableBuffering();
    await next();
});
app.UseAuthentication();
app.UseRateLimiter();
app.UseAuthorization();

app.UseAlways200ResponseWrapper();

app.RegisterEndpoints();

app.Run();

static void SeedData(IHost app)
{
    var scopedFactory = app.Services.GetService<IServiceScopeFactory>()
        ?? throw new InvalidOperationException("ServiceScopeFactory not found.");

    using var scope = scopedFactory.CreateScope();
    var service = scope.ServiceProvider.GetService<DataSeeder>()
        ?? throw new InvalidOperationException("DataSeeder service not found.");

    service.Seed();
}
