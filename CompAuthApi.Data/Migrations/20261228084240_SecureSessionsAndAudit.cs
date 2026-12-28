using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace CompAuthApi.Data.Migrations
{
    /// <inheritdoc />
    public partial class SecureSessionsAndAudit : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<string>(
                name: "ClientType",
                table: "UserSessions",
                type: "nvarchar(16)",
                maxLength: 16,
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "LastIpAddress",
                table: "UserSessions",
                type: "nvarchar(64)",
                maxLength: 64,
                nullable: true);

            migrationBuilder.AddColumn<DateTimeOffset>(
                name: "MfaVerifiedAt",
                table: "UserSessions",
                type: "datetimeoffset",
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "RefreshTokenHash",
                table: "UserSessions",
                type: "nvarchar(64)",
                maxLength: 64,
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "RevocationReason",
                table: "UserSessions",
                type: "nvarchar(64)",
                maxLength: 64,
                nullable: true);

            migrationBuilder.AddColumn<DateTimeOffset>(
                name: "RevokedAt",
                table: "UserSessions",
                type: "datetimeoffset",
                nullable: true);

            // Existing sessions have no verifiable MFA evidence. Require a fresh login on cutover.
            migrationBuilder.Sql(@"
                UPDATE [UserSessions] SET [IsActive] = 0, [RefreshToken] = NULL,
                  [RevokedAt] = SYSUTCDATETIME(), [RevocationReason] = 'security_cutover'
                  WHERE [IsActive] = 1 OR [RefreshToken] IS NOT NULL;
                UPDATE [UserSecurity] SET [RefreshToken] = NULL, [RefreshTokenExpiry] = NULL
                  WHERE [RefreshToken] IS NOT NULL;");

            migrationBuilder.CreateTable(
                name: "ConsumedRefreshTokens",
                columns: table => new
                {
                    Hash = table.Column<string>(type: "nvarchar(64)", maxLength: 64, nullable: false),
                    SessionRowId = table.Column<int>(type: "int", nullable: false),
                    ExpiresAt = table.Column<DateTimeOffset>(type: "datetimeoffset", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_ConsumedRefreshTokens", x => x.Hash);
                });

            migrationBuilder.CreateTable(
                name: "SecurityAuditEvents",
                columns: table => new
                {
                    Id = table.Column<long>(type: "bigint", nullable: false)
                        .Annotation("SqlServer:Identity", "1, 1"),
                    EventAt = table.Column<DateTimeOffset>(type: "datetimeoffset", nullable: false),
                    UserId = table.Column<int>(type: "int", nullable: true),
                    EventType = table.Column<string>(type: "nvarchar(64)", maxLength: 64, nullable: false),
                    SessionCorrelationId = table.Column<string>(type: "nvarchar(64)", maxLength: 64, nullable: true),
                    TokenId = table.Column<string>(type: "nvarchar(64)", maxLength: 64, nullable: true),
                    CorrelationId = table.Column<string>(type: "nvarchar(64)", maxLength: 64, nullable: true),
                    ClientIp = table.Column<string>(type: "nvarchar(64)", maxLength: 64, nullable: true),
                    PeerIp = table.Column<string>(type: "nvarchar(64)", maxLength: 64, nullable: true),
                    WafRequestId = table.Column<string>(type: "nvarchar(128)", maxLength: 128, nullable: true),
                    Route = table.Column<string>(type: "nvarchar(200)", maxLength: 200, nullable: true),
                    StatusCode = table.Column<int>(type: "int", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_SecurityAuditEvents", x => x.Id);
                });

            migrationBuilder.CreateIndex(
                name: "IX_UserSessions_RefreshTokenHash",
                table: "UserSessions",
                column: "RefreshTokenHash",
                unique: true,
                filter: "[RefreshTokenHash] IS NOT NULL");

            migrationBuilder.CreateIndex(
                name: "IX_SecurityAuditEvents_SessionCorrelationId",
                table: "SecurityAuditEvents",
                column: "SessionCorrelationId");

            migrationBuilder.CreateIndex(
                name: "IX_SecurityAuditEvents_UserId_EventAt",
                table: "SecurityAuditEvents",
                columns: new[] { "UserId", "EventAt" });
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "ConsumedRefreshTokens");

            migrationBuilder.DropTable(
                name: "SecurityAuditEvents");

            migrationBuilder.DropIndex(
                name: "IX_UserSessions_RefreshTokenHash",
                table: "UserSessions");

            migrationBuilder.DropColumn(
                name: "ClientType",
                table: "UserSessions");

            migrationBuilder.DropColumn(
                name: "LastIpAddress",
                table: "UserSessions");

            migrationBuilder.DropColumn(
                name: "MfaVerifiedAt",
                table: "UserSessions");

            migrationBuilder.DropColumn(
                name: "RefreshTokenHash",
                table: "UserSessions");

            migrationBuilder.DropColumn(
                name: "RevocationReason",
                table: "UserSessions");

            migrationBuilder.DropColumn(
                name: "RevokedAt",
                table: "UserSessions");
        }
    }
}
