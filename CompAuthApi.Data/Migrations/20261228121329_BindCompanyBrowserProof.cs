using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace CompAuthApi.Data.Migrations
{
    /// <inheritdoc />
    public partial class BindCompanyBrowserProof : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<string>(
                name: "BrowserKeyHash",
                table: "UserSessions",
                type: "nvarchar(64)",
                maxLength: 64,
                nullable: true);

            // Pre-cutover browser sessions have no private key and cannot sign logout.
            migrationBuilder.Sql(@"UPDATE [UserSessions]
                SET [IsActive] = 0, [RefreshTokenHash] = NULL, [RefreshToken] = NULL,
                    [RevocationReason] = 'browser_key_cutover', [RevokedAt] = SYSUTCDATETIME()
                WHERE [ClientType] = 'web' AND [BrowserKeyHash] IS NULL AND [IsActive] = 1");

            migrationBuilder.CreateTable(
                name: "BrowserProofUses",
                columns: table => new
                {
                    Id = table.Column<string>(type: "nvarchar(64)", maxLength: 64, nullable: false),
                    ExpiresAt = table.Column<DateTimeOffset>(type: "datetimeoffset", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_BrowserProofUses", x => x.Id);
                });

            migrationBuilder.CreateIndex(
                name: "IX_BrowserProofUses_ExpiresAt",
                table: "BrowserProofUses",
                column: "ExpiresAt");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "BrowserProofUses");

            migrationBuilder.DropColumn(
                name: "BrowserKeyHash",
                table: "UserSessions");
        }
    }
}
