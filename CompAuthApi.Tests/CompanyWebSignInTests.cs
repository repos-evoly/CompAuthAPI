using System.IdentityModel.Tokens.Jwt;
using System.Net;
using System.Net.Http.Json;
using System.Security.Claims;
using System.Text.Json;
using CompAuthApi.Core.Abstractions;
using CompAuthApi.Core.Dtos;
using CompAuthApi.Core.Repositories;
using CompAuthApi.Core.Startup;
using CompAuthApi.Data.Context;
using CompAuthApi.Data.Models;
using CompAuthApi.Endpoints;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using OtpNet;

namespace CompAuthApi.Tests;

public sealed class CompanyWebSignInTests
{
    [Theory]
    [InlineData("missingsDocuments")]
    [InlineData("missingInformation")]
    [InlineData("missingKyc")]
    [InlineData("underReview")]
    [InlineData("rejected")]
    [InlineData("inactiveUser")]
    public async Task MobileBlockReturnsExplanationWithoutSessionOrCompletionGrant(string status)
    {
        await using var test = await Fixture.Create();
        test.Gate.Status = status;
        test.Gate.Scope = "documents";
        var context = test.Request("phone");
        context.SetEndpoint(new Endpoint(null, new EndpointMetadataCollection(new MobileAuthEndpoints.CompanySignIn()), "mobile"));
        var result = Json(await test.Verify(context, 0));
        var block = result.GetProperty("companyBlock");
        Assert.Equal(status, block.GetProperty("status").GetString());
        Assert.Equal("Bank explanation", block.GetProperty("message").GetString());
        Assert.False(result.TryGetProperty("accessToken", out _));
        Assert.False(result.TryGetProperty("completionToken", out _));
        Assert.Empty(await test.Db.UserSessions.ToListAsync());

        test.Gate.Status = "approved";
        test.Gate.Scope = null;
        var approved = await test.Verify(context, 1);
        Assert.True(Json(approved).TryGetProperty("accessToken", out _));
        Assert.Single(await test.Db.UserSessions.Where(s => s.IsActive).ToListAsync());
        await AuthEndpoints.UndoMobileSignInAsync(test.Db, approved);
        var ended = await test.Db.UserSessions.AsNoTracking().SingleAsync();
        Assert.False(ended.IsActive);
        Assert.Null(ended.RefreshToken);
    }

    private const string Secret = "JBSWY3DPEHPK3PXP";
    private const string Password = "test-password";
    private static readonly IConfiguration Config = new ConfigurationBuilder().AddInMemoryCollection(
        new Dictionary<string, string?> {
            ["Jwt:Key"] = new string('x', 64), ["Jwt:Issuer"] = "test", ["Jwt:Audience"] = "normal-session",
            ["COMPGATE_API_BASE_URL"] = "http://gate.example.test/compgateapi/"
        }).Build();

    [Theory]
    [InlineData("missingsDocuments", "documents")]
    [InlineData("missingInformation", "information")]
    [InlineData("missingKyc", null)]
    [InlineData("rejected", null)]
    public async Task UnapprovedCompanyGetsDecisionWithoutAnActiveSession(string status, string? scope)
    {
        await using var test = await Fixture.Create();
        test.Gate.Status = status;
        test.Gate.Scope = scope;
        var result = Json(await test.Verify(await test.Begin("browser-a"), 0));
        Assert.Equal(status, result.GetProperty("companyAccess").GetProperty("status").GetString());
        Assert.Equal("Bank explanation", result.GetProperty("companyAccess").GetProperty("message").GetString());
        Assert.False(result.TryGetProperty("accessToken", out _));
        var completion = result.GetProperty("completionToken").GetString();
        if (scope is null) Assert.Null(completion);
        else
        {
            var token = new JwtSecurityTokenHandler().ReadJwtToken(completion);
            Assert.Equal("compgate-company-web-access", Assert.Single(token.Audiences));
            Assert.Equal(scope, token.Claims.Single(c => c.Type == "company_access").Value);
            Assert.Equal("123456", token.Claims.Single(c => c.Type == "company_code").Value);
        }
        Assert.Empty(await test.Db.UserSessions.ToListAsync());
    }

    [Theory]
    [InlineData("browser-a")]
    [InlineData("browser-b")]
    public async Task ApprovalAndConfirmedLogoutPermitImmediateSignIn(string nextDevice)
    {
        await using var test = await Fixture.Create();
        test.Gate.Status = "underReview";
        Assert.Equal("underReview", Json(await test.Verify(await test.Begin("browser-a"), -1))
            .GetProperty("companyAccess").GetProperty("status").GetString());
        Assert.Empty(await test.Db.UserSessions.ToListAsync());

        test.Gate.Status = "approved";
        var first = Json(await test.Verify(await test.Begin("browser-a"), 0));
        var sessionId = first.GetProperty("sessionId").GetString()!;
        Assert.Single(await test.Db.UserSessions.Where(s => s.IsActive).ToListAsync());
        var secondBrowser = Json(await AuthEndpoints.Login(test.Db, Config, new Geo(), test.Request("browser-b"),
            new LoginDto { Login = "user42", Password = Password }));
        Assert.Equal("AUTH_USER_SESSION_ACTIVE", secondBrowser.GetProperty("code").GetString());

        var context = test.Request("browser-a");
        context.User = new ClaimsPrincipal(new ClaimsIdentity(new[]
        {
            new Claim(ClaimTypes.NameIdentifier, "42"), new Claim("sessionId", sessionId)
        }, "test"));
        Assert.True(Json(await AuthEndpoints.Logout(test.Db, context)).GetProperty("success").GetBoolean());
        Assert.True(Json(await AuthEndpoints.Logout(test.Db, context)).GetProperty("success").GetBoolean());
        var ended = await test.Db.UserSessions.AsNoTracking().SingleAsync();
        Assert.False(ended.IsActive);
        Assert.Null(ended.RefreshToken);
        Assert.NotNull(ended.LoggedOutAt);
        Assert.Null((await test.Db.UserSecurities.AsNoTracking().SingleAsync(u => u.UserId == 42)).RefreshToken);
        var refresh = await AuthEndpoints.RefreshToken(test.Db, Config,
            new RefreshTokenRequestDto { RefreshToken = first.GetProperty("refreshToken").GetString()! });
        Assert.Equal(401, ((IStatusCodeHttpResult)refresh).StatusCode);

        // Use a different valid TOTP time step, without waiting or changing the database.
        var second = Json(await test.Verify(await test.Begin(nextDevice), 1));
        Assert.NotEqual(sessionId, second.GetProperty("sessionId").GetString());
        Assert.Equal(nextDevice, (await test.Db.UserSessions.AsNoTracking().SingleAsync(s => s.IsActive)).DeviceId);
    }

    [Fact]
    public async Task FailedCompanyLookupAndPasswordProofCreateNoSession()
    {
        await using var test = await Fixture.Create();
        test.Gate.Fail = true;
        var missingProof = await test.Verify(test.Request("browser-a"), -1);
        Assert.Equal(401, ((IStatusCodeHttpResult)missingProof).StatusCode);
        var failure = await test.Verify(await test.Begin("browser-a"), 0);
        Assert.Equal(503, ((IStatusCodeHttpResult)failure).StatusCode);
        Assert.Empty(await test.Db.UserSessions.ToListAsync());
    }

    [Fact]
    public async Task InitialEnrollmentCanFinishWithoutStartingABankingSession()
    {
        await using var test = await Fixture.Create();
        var security = await test.Db.UserSecurities.SingleAsync(u => u.UserId == 42);
        security.IsTwoFactorEnabled = false;
        await test.Db.SaveChangesAsync();

        test.Gate.Status = "missingInformation";
        test.Gate.Scope = "information";
        var context = await test.Begin("browser-a", initial: true);
        var result = Json(await AuthEndpoints.VerifyInitialTwoFactorSetup(test.Db, Config, new Geo(), context,
            new VerifyTwoFactorDto { Login = "user42", Token = test.Code(0) }));
        Assert.Equal("missingInformation", result.GetProperty("companyAccess").GetProperty("status").GetString());
        Assert.True((await test.Db.UserSecurities.AsNoTracking().SingleAsync(u => u.UserId == 42)).IsTwoFactorEnabled);
        Assert.Empty(await test.Db.UserSessions.ToListAsync());
    }

    [Fact]
    public async Task WebLogoutRevokesTheBearerAndCanBeRetriedAfterConfirmationWasLost()
    {
        await using var test = await Fixture.Create();
        var builder = WebApplication.CreateBuilder(new WebApplicationOptions { EnvironmentName = "Testing" });
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        builder.Logging.ClearProviders();
        builder.Configuration.AddConfiguration(Config);
        builder.Services.RegisterAuths(Config["Jwt:Issuer"]!, Config["Jwt:Audience"]!, Config["Jwt:Key"]!);
        builder.Services.AddDataProtection().UseEphemeralDataProtectionProvider();
        var options = new DbContextOptionsBuilder<CompAuthApiDbContext>()
            .UseSqlite(test.Db.Database.GetDbConnection()).Options;
        builder.Services.AddScoped<CompAuthApiDbContext>(_ => new MobileAccessPolicyTests.TestDb(options));
        builder.Services.AddSingleton<IHttpClientFactory>(test.Gate);
        builder.Services.AddScoped<IGeoFenceService, Geo>();
        builder.Services.AddScoped<IQrCodeRepository, QrCodeRepository>();
        await using var app = builder.Build();
        app.UseAuthentication();
        app.UseAuthorization();
        app.UseAlways200ResponseWrapper();
        new AuthEndpoints().RegisterEndpoints(app);
        await app.StartAsync();

        using var client = new HttpClient { BaseAddress = new Uri(app.Urls.Single()) };
        client.DefaultRequestHeaders.Add("Cookie", "authDeviceId=browser-a");
        using var login = await client.PostAsJsonAsync("api/auth/company/login", new { login = "user42", password = Password });
        login.EnsureSuccessStatusCode();
        var challenge = await login.Content.ReadFromJsonAsync<JsonElement>();
        using var verificationRequest = new HttpRequestMessage(HttpMethod.Post, "api/auth/company/verify-2fa")
        {
            Content = JsonContent.Create(new { login = "user42", token = test.Code(0) })
        };
        verificationRequest.Headers.Add(CompanyWebAccess.PasswordProofHeader, challenge.GetProperty("passwordProof").GetString());
        using var verification = await client.SendAsync(verificationRequest);
        verification.EnsureSuccessStatusCode();
        var tokens = await verification.Content.ReadFromJsonAsync<JsonElement>();
        client.DefaultRequestHeaders.Authorization = new("Bearer", tokens.GetProperty("accessToken").GetString());
        using var active = await client.GetAsync("api/auth/session/validate");
        Assert.Equal(HttpStatusCode.NoContent, active.StatusCode);

        using var logout = await client.PostAsync("api/auth/logout", null);
        Assert.Equal(HttpStatusCode.OK, logout.StatusCode);
        Assert.True((await logout.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("success").GetBoolean());
        using var inactive = await client.GetAsync("api/auth/session/validate");
        Assert.Equal(HttpStatusCode.Unauthorized, inactive.StatusCode);
        using var retry = await client.PostAsync("api/auth/logout", null);
        Assert.True((await retry.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("success").GetBoolean());
    }

    private static JsonElement Json(IResult result) =>
        JsonSerializer.SerializeToElement(((IValueHttpResult)result).Value, new JsonSerializerOptions(JsonSerializerDefaults.Web));

    private sealed class Fixture(MobileAccessPolicyTests.Fixture database) : IAsyncDisposable
    {
        private DateTime codeTime;
        private readonly EphemeralDataProtectionProvider protection = new();
        private ServiceProvider services = null!;
        public GateStub Gate { get; } = new();
        public MobileAccessPolicyTests.TestDb Db => database.Db;

        public static async Task<Fixture> Create()
        {
            var fixture = new Fixture(await MobileAccessPolicyTests.Fixture.Create());
            fixture.services = new ServiceCollection()
                .AddSingleton<IDataProtectionProvider>(fixture.protection)
                .AddSingleton<IHttpClientFactory>(fixture.Gate).BuildServiceProvider();
            fixture.Db.Settings.Add(new Settings { Id = 1, IsTwoFactorAuthEnabled = true });
            var user = await fixture.Db.Users.Include(u => u.UserSecurity).SingleAsync(u => u.Id == 42);
            user.Password = BCrypt.Net.BCrypt.HashPassword(Password, 4);
            user.UserSecurity.IsTwoFactorEnabled = true;
            user.UserSecurity.TwoFactorSecretKey = Secret;
            await fixture.Db.SaveChangesAsync();
            var remaining = 30 - DateTimeOffset.UtcNow.ToUnixTimeSeconds() % 30;
            if (remaining <= 3) await Task.Delay(TimeSpan.FromSeconds(remaining));
            fixture.codeTime = DateTime.UtcNow;
            return fixture;
        }

        public DefaultHttpContext Request(string device)
        {
            var context = new DefaultHttpContext { RequestServices = services };
            context.Request.Headers.Cookie = $"authDeviceId={device}";
            context.SetEndpoint(new Endpoint(null, new EndpointMetadataCollection(new CompanyWebAccess()), "company sign-in"));
            return context;
        }

        public async Task<DefaultHttpContext> Begin(string device, bool initial = false)
        {
            var context = Request(device);
            var response = Json(await AuthEndpoints.Login(Db, Config, new Geo(), context,
                new LoginDto { Login = "user42", Password = Password }, protection));
            Assert.True(response.GetProperty(initial ? "requiresTwoFactorEnable" : "requiresTwoFactor").GetBoolean());
            context.Request.Headers[CompanyWebAccess.PasswordProofHeader] = response.GetProperty("passwordProof").GetString();
            return context;
        }

        public string Code(int steps) => new Totp(Base32Encoding.ToBytes(Secret)).ComputeTotp(codeTime.AddSeconds(30 * steps));
        public Task<IResult> Verify(DefaultHttpContext context, int steps) =>
            AuthEndpoints.VerifyTwoFactorAuthentication(Db, Config, new Geo(), context,
                new VerifyTwoFactorDto { Login = "user42", Token = Code(steps) });

        public async ValueTask DisposeAsync()
        {
            await services.DisposeAsync();
            await database.DisposeAsync();
        }
    }

    private sealed class GateStub : HttpMessageHandler, IHttpClientFactory
    {
        public string Status { get; set; } = "approved";
        public string? Scope { get; set; }
        public bool Fail { get; set; }
        public HttpClient CreateClient(string name) => new(this, disposeHandler: false);
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Assert.Equal("/compgateapi/api/company-access/sign-in", request.RequestUri!.AbsolutePath);
            Assert.Equal("Bearer", request.Headers.Authorization?.Scheme);
            var token = new JwtSecurityTokenHandler().ReadJwtToken(request.Headers.Authorization?.Parameter);
            Assert.Equal("sign-in", token.Claims.Single(c => c.Type == "company_access").Value);
            if (Fail) return Task.FromResult(new HttpResponseMessage(HttpStatusCode.ServiceUnavailable));
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = JsonContent.Create(new
            {
                status = Status, message = "Bank explanation", companyCode = "123456", completion = Scope,
                profile = Status == "approved" ? new
                {
                    accounts = new[] { "test-account" }, isCompanyAdmin = true, permissions = Array.Empty<string>(),
                    servicePackageId = 1, enabledTransactionCategories = Array.Empty<string>()
                } : null
            }) });
        }
    }

    private sealed class Geo : IGeoFenceService
    {
        public Task<GeoFenceEvaluationDto> EvaluateLoginAsync(User user, HttpContext context, DateTimeOffset now,
            CancellationToken cancellationToken = default) => Task.FromResult(new GeoFenceEvaluationDto());
        public Task RecordLoginEventAsync(User user, GeoFenceEvaluationDto evaluation, DateTimeOffset now,
            bool isSuccessful, string? sessionId = null, string? failureCode = null, string? failureReason = null,
            CancellationToken cancellationToken = default) => Task.CompletedTask;
    }
}
