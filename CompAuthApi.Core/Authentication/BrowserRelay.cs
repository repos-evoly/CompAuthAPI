using System;
using System.IO;
using System.Linq;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;

namespace CompanyGateway.Security;

// The Next server verifies the browser signature before translating the public route.
// Sign the translated request too, so a bearer cannot be used directly against an API.
public sealed record BrowserRelay(string Time, string Nonce, string Key)
{
    public const string Header = "X-CG-Relay";
    public const string Verified = "CompanyGateway.VerifiedBrowser";
    private static string Encode(byte[] value) => Convert.ToBase64String(value).TrimEnd('=').Replace('+','-').Replace('/','_');
    private static string Digest(string text) => Encode(SHA256.HashData(Encoding.UTF8.GetBytes(text)));
    private static bool Hex(string s, int size) => s.Length == size && s.All(char.IsAsciiHexDigit);
    private static string ApiPath(string target)
    {
        var i = target.IndexOf("/api/", StringComparison.OrdinalIgnoreCase);
        return i < 0 ? "" : target[i..];
    }

    public string Sign(string secret, string service, string method, string path, string contentType, string token, byte[] bodyHash)
    {
        if (!Hex(secret, 64) || ApiPath(path).Length == 0) throw new InvalidOperationException("Missing browser relay configuration.");
        var message = string.Join("\n", "cg1", service, Time, Nonce, Key, method, ApiPath(path), contentType,
            Digest(token), Encode(bodyHash));
        var mac = HMACSHA256.HashData(Convert.FromHexString(secret), Encoding.UTF8.GetBytes(message));
        return string.Join(".", Time, Nonce, Key, Encode(mac));
    }

    public static async Task<BrowserRelay?> VerifyAsync(HttpContext http, string service, string? expectedKey = null)
    {
        var request = http.Request;
        var raw = request.Headers[Header].ToString();
        if (raw.Length != 152) return null;
        var parts = raw.Split('.');
        if (parts.Length != 4 || parts[0].Length != 10 || !long.TryParse(parts[0], out var time) ||
            Math.Abs(DateTimeOffset.UtcNow.ToUnixTimeSeconds() - time) > 60 || !Hex(parts[1], 32) || !Hex(parts[2], 64) ||
            (expectedKey != null && parts[2] != expectedKey)) return null;
        var secret = http.RequestServices.GetRequiredService<IConfiguration>()["BrowserProof:RelayKey"];
        if (secret == null || !Hex(secret, 64)) return null;
        var path = http.Features.Get<IHttpRequestFeature>()?.RawTarget;
        if (string.IsNullOrEmpty(path)) path = request.Path.ToUriComponent() + request.QueryString;
        if (ApiPath(path).Length == 0) return null;
        var auth = request.Headers.Authorization.ToString();
        var token = auth.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase) ? auth[7..] : "";
        request.EnableBuffering();
        var position = request.Body.Position;
        request.Body.Position = 0;
        byte[] hash;
        try { hash = await SHA256.HashDataAsync(request.Body, http.RequestAborted); }
        finally { request.Body.Position = position; }
        var relay = new BrowserRelay(parts[0], parts[1], parts[2]);
        var expected = relay.Sign(secret, service, request.Method, path, request.ContentType ?? "", token, hash);
        return CryptographicOperations.FixedTimeEquals(Encoding.ASCII.GetBytes(expected), Encoding.ASCII.GetBytes(raw)) ? relay : null;
    }
}
