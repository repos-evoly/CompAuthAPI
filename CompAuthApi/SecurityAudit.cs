using CompAuthApi.Data.Context;
using CompAuthApi.Data.Models;

internal static class SecurityAudit
{
    public static async Task Record(HttpContext ctx, RequestDelegate next)
    {
        var status = 500;
        try
        {
            await next(ctx);
            status = ctx.Items["AuditStatus"] as int? ?? ctx.Response.StatusCode;
        }
        finally
        {
            if (status >= 400 || (ctx.Request.Method == "POST" && ctx.Request.Path.StartsWithSegments("/api")))
            {
                try
                {
                    await using var scope = ctx.RequestServices.CreateAsyncScope();
                    var db = scope.ServiceProvider.GetRequiredService<CompAuthApiDbContext>();
                    var route = (ctx.GetEndpoint() as RouteEndpoint)?.RoutePattern.RawText ?? "unmatched";
                    var outcome = status >= 500 ? "REQUEST_FAILED" : ctx.Items["SecurityEvent"] as string ??
                        (status >= 400 ? "REQUEST_REJECTED" : "REQUEST_COMPLETED");
                    db.SecurityAuditEvents.Add(new SecurityAuditEvent {
                        EventType = outcome, StatusCode = status, Route = route,
                        UserId = ctx.Items["SecurityUser"] as int?,
                        TokenId = ctx.User.FindFirst("jti")?.Value,
                        SessionCorrelationId = ctx.Items["SecuritySession"] as string,
                        CorrelationId = ctx.Items["AuditTrace"] as string,
                        PeerIp = ctx.Connection.RemoteIpAddress?.ToString(),
                        ClientIp = ctx.Items["VerifiedClientIp"] as string,
                        WafRequestId = ctx.Items["WafRequestId"] as string
                    });
                    using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
                    await db.SaveChangesAsync(timeout.Token);
                }
                catch (Exception e)
                {
                    ctx.RequestServices.GetRequiredService<ILoggerFactory>().CreateLogger("SecurityAudit")
                        .LogCritical("Audit write failed {Trace} {ErrorType}", ctx.TraceIdentifier, e.GetType().Name);
                }
            }
        }
    }
}
