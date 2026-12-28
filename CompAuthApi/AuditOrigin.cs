using System.Net;
using System.Diagnostics;

internal static class AuditOrigin
{
    public static Task Capture(HttpContext context, RequestDelegate next)
    {
        var peer = context.Connection.RemoteIpAddress;
        var trusted = context.RequestServices.GetRequiredService<IConfiguration>()
            .GetSection("ClientIpTracking:TrustedProxies").Get<string[]>() ?? [];
        // Only opt in when the immediate upstream replaces these headers itself.
        if (peer != null && trusted.Any(value => IPAddress.TryParse(value, out var proxy) &&
                peer.MapToIPv6().Equals(proxy.MapToIPv6())) &&
            IPAddress.TryParse(context.Request.Headers["X-Verified-Client-IP"].ToString(), out var ip))
        {
            context.Items["VerifiedClientIp"] = ip.ToString();
            var requestId = context.Request.Headers["X-Waf-Request-Id"].ToString();
            if (requestId.Length is > 0 and <= 128 && requestId.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_'))
                context.Items["WafRequestId"] = requestId;
            if (int.TryParse(context.Request.Headers["X-Verified-Client-Port"], out var port) && port is > 0 and <= 65535)
                context.Items["ClientPort"] = port;
        }
        context.Items["AuditTrace"] = Activity.Current?.TraceId.ToString() ?? Guid.NewGuid().ToString("N");
        return next(context);
    }
}
