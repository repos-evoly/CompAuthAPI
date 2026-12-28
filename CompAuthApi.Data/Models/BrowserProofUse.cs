using System.ComponentModel.DataAnnotations;
using Microsoft.EntityFrameworkCore;

namespace CompAuthApi.Data.Models;

[Index(nameof(ExpiresAt))]
public sealed class BrowserProofUse
{
    [Key, MaxLength(64)] public string Id { get; set; } = "";
    public DateTimeOffset ExpiresAt { get; set; }
}
