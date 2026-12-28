using CompanyGateway.Security;
using CompAuthApi.Data.Context;
using CompAuthApi.Data.Models;
using Microsoft.AspNetCore.Http;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace CompAuthApi.Core.Authentication;

public static class BrowserProofStore
{
    public static async Task<bool> ConsumeAsync(HttpContext http, string? expectedKey = null, bool refresh = false)
    {
        var relay = await BrowserRelay.VerifyAsync(http, "auth", expectedKey);
        if (relay == null)
        {
            http.Items["SecurityEvent"] = "BROWSER_PROOF_REJECTED";
            return false;
        }

        // A heartbeat and its automatic refresh are distinct operations.
        var id = AccessKeys.Digest((refresh ? "refresh:" : "request:") + relay.Key + ":" + relay.Nonce);
        await using var scope = http.RequestServices.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<CompAuthApiDbContext>();
        var now = DateTimeOffset.UtcNow;
        if (Random.Shared.Next(128) == 0)
            await db.BrowserProofUses.Where(row => row.ExpiresAt < now).ExecuteDeleteAsync(http.RequestAborted);
        db.BrowserProofUses.Add(new BrowserProofUse { Id = id, ExpiresAt = now.AddMinutes(3) });
        try { await db.SaveChangesAsync(http.RequestAborted); }
        catch (DbUpdateException) when (!http.RequestAborted.IsCancellationRequested)
        {
            if (!await db.BrowserProofUses.AsNoTracking().AnyAsync(row => row.Id == id, http.RequestAborted)) throw;
            http.Items["SecurityEvent"] = "BROWSER_PROOF_REPLAY";
            return false;
        }
        http.Items[BrowserRelay.Verified] = relay;
        return true;
    }
}
