using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Configuration;
using Microsoft.IdentityModel.Tokens;

namespace CompAuthApi.Core.Authentication;

public static class AccessKeys
{
    public static RsaSecurityKey Read(string pem)
    {
        var rsa = RSA.Create();
        rsa.ImportFromPem(pem);
        if (rsa.KeySize < 2048) throw new InvalidOperationException("RSA signing keys require at least 2048 bits.");
        return new RsaSecurityKey(rsa) { KeyId = Convert.ToHexString(SHA256.HashData(rsa.ExportSubjectPublicKeyInfo())) };
    }

    private static readonly System.Runtime.CompilerServices.ConditionalWeakTable<IConfiguration, SigningCredentials> Keys = new();
    public static SigningCredentials Signer(IConfiguration config) => Keys.GetValue(config, c =>
    {
        var key = Read(c["Jwt:PrivateKeyPem"] ?? throw new InvalidOperationException("Missing Jwt:PrivateKeyPem"));
        if (!key.Rsa.ExportParameters(true).D!.Any()) throw new InvalidOperationException("RSA private key required.");
        return new SigningCredentials(key, SecurityAlgorithms.RsaSha256);
    });

    public static string Digest(string value) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(value)));
}
