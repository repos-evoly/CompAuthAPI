using System.ComponentModel.DataAnnotations;
using Microsoft.EntityFrameworkCore;

namespace CompAuthApi.Data.Models;

[Index(nameof(UserId), nameof(EventAt))]
[Index(nameof(SessionCorrelationId))]
public sealed class SecurityAuditEvent
{
    public long Id { get; set; }
    public DateTimeOffset EventAt { get; set; } = DateTimeOffset.UtcNow;
    public int? UserId { get; set; }
    [MaxLength(64)] public string EventType { get; set; } = "";
    [MaxLength(64)] public string? SessionCorrelationId { get; set; }
    [MaxLength(64)] public string? TokenId { get; set; }
    [MaxLength(64)] public string? CorrelationId { get; set; }
    [MaxLength(64)] public string? ClientIp { get; set; }
    [MaxLength(64)] public string? PeerIp { get; set; }
    [MaxLength(128)] public string? WafRequestId { get; set; }
    [MaxLength(200)] public string? Route { get; set; }
    public int? StatusCode { get; set; }
}

public sealed class ConsumedRefreshToken
{
    [Key, MaxLength(64)] public string Hash { get; set; } = "";
    public int SessionRowId { get; set; }
    public DateTimeOffset ExpiresAt { get; set; }
}
