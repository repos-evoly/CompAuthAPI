using System.IdentityModel.Tokens.Jwt;
using System.Net.Http.Headers;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using CompAuthApi.Core.Authentication;
using CompAuthApi.Data.Models;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.IdentityModel.Tokens;

namespace CompAuthApi.Endpoints;

internal sealed class CompanyWebAccess
{
    internal const string PasswordProofHeader = "X-Company-SignIn-Proof";
    private const string Audience = "compgate-company-web-access";
    private static readonly TimeSpan PasswordProofLifetime = TimeSpan.FromMinutes(2);
    private static readonly TimeSpan CompletionLifetime = TimeSpan.FromMinutes(20);

    internal static string? BrowserKey(HttpContext context) =>
        (context.Items[CompanyGateway.Security.BrowserRelay.Verified] as CompanyGateway.Security.BrowserRelay)?.Key;

    internal static bool AppliesTo(HttpContext context) =>
        context.GetEndpoint()?.Metadata.GetMetadata<CompanyWebAccess>() is not null;

    internal sealed class AdminLogin { }
    internal static bool NeedsProof(HttpContext context) =>
        AppliesTo(context) || context.GetEndpoint()?.Metadata.GetMetadata<AdminLogin>() is not null;

    internal static string IssuePasswordProof(HttpContext context, User user, string deviceId) =>
        Protector(context).Protect(PasswordProof(context, user, deviceId), PasswordProofLifetime);

    internal static bool HasPasswordProof(HttpContext context, User user, string deviceId)
    {
        if (!NeedsProof(context)) return true;
        var proof = context.Request.Headers[PasswordProofHeader].ToString();
        if (proof.Length is 0 or > 2048) return false;
        try { return Protector(context).Unprotect(proof) == PasswordProof(context, user, deviceId); }
        catch (CryptographicException) { return false; }
    }

    internal static async Task<Decision?> ReadAsync(HttpContext context, IConfiguration config, User user)
    {
        var root = config["COMPGATE_API_BASE_URL"] ?? config["AuthenticatorReenrollment:CompGateBaseUrl"];
        if (!Uri.TryCreate(root?.TrimEnd('/') + "/", UriKind.Absolute, out var baseUri) ||
            baseUri.Scheme is not ("http" or "https"))
            return null;

        var scope = context.GetEndpoint()?.Metadata.GetMetadata<AdminLogin>() != null ? "admin-sign-in" : "sign-in";
        using var client = context.RequestServices.GetRequiredService<IHttpClientFactory>().CreateClient("CompanyWebAccess");
        using var request = new HttpRequestMessage(HttpMethod.Get, new Uri(baseUri, "api/company-access/" + scope));
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer",
            IssueToken(config, user.Id, scope, null, TimeSpan.FromMinutes(1)));
        try
        {
            using var response = await client.SendAsync(request, context.RequestAborted);
            if (!response.IsSuccessStatusCode) return null;
            var decision = await response.Content.ReadFromJsonAsync<Decision>(cancellationToken: context.RequestAborted);
            return string.IsNullOrWhiteSpace(decision?.Status) ? null : decision;
        }
        catch (HttpRequestException) { return null; }
        catch (JsonException) { return null; }
        catch (OperationCanceledException) when (!context.RequestAborted.IsCancellationRequested) { return null; }
    }

    internal static string? IssueCompletionToken(IConfiguration config, User user, Decision decision, string? browserKey) =>
        decision is { Completion: "documents" or "information", CompanyCode: { Length: > 0 } }
            ? IssueToken(config, user.Id, decision.Completion, decision.CompanyCode, CompletionLifetime, browserKey)
            : null;

    private static string IssueToken(IConfiguration config, int userId, string scope, string? companyCode, TimeSpan lifetime, string? browserKey = null)
    {
        var claims = new List<Claim> { new("sub", userId.ToString()), new("company_access", scope) };
        if (browserKey != null) claims.Add(new Claim("browser_key", browserKey));
        if (companyCode is not null) claims.Add(new Claim("company_code", companyCode));
        var now = DateTime.UtcNow;
        var jwt = new JwtSecurityToken(
            config["Jwt:Issuer"], Audience, claims, now, now.Add(lifetime),
            AccessKeys.Signer(config));
        return new JwtSecurityTokenHandler().WriteToken(jwt);
    }

    private static ITimeLimitedDataProtector Protector(HttpContext context) =>
        context.RequestServices.GetRequiredService<IDataProtectionProvider>()
            .CreateProtector(AppliesTo(context) ? "CompAuth.CompanyWebAccess.PasswordProof.v2" : "CompAuth.Admin.PasswordProof.v2").ToTimeLimitedDataProtector();

    private static string PasswordProof(HttpContext context, User user, string deviceId) =>
        $"{user.Id}:{deviceId}:{AuthenticatorRecoveryService.Hash(user.Password)}:{BrowserKey(context)}";

    internal sealed record Decision(string Status, string? Message, string? CompanyCode, string? Completion, Profile? Profile);
    internal sealed record Profile(string[] Accounts, bool IsCompanyAdmin, string[] Permissions,
        int ServicePackageId, string[] EnabledTransactionCategories);
}
