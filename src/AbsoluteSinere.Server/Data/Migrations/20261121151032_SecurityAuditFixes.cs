using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace AbsoluteSinere.Data.Migrations
{
    /// <inheritdoc />
    public partial class SecurityAuditFixes : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropIndex(
                name: "IX_ExternalIdentities_Issuer_Subject",
                schema: "sinere",
                table: "ExternalIdentities");

            migrationBuilder.AddColumn<Guid>(
                name: "ParentSessionId",
                schema: "sinere",
                table: "Sessions",
                type: "uniqueidentifier",
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "DecoyCodes",
                schema: "sinere",
                table: "QrLoginChallenges",
                type: "nvarchar(32)",
                maxLength: 32,
                nullable: false,
                defaultValue: "");

            migrationBuilder.CreateIndex(
                name: "IX_SigningKeys_Use_Active",
                schema: "sinere",
                table: "SigningKeys",
                column: "Use",
                unique: true,
                filter: "[Status] = N'Active'");

            migrationBuilder.CreateIndex(
                name: "IX_Sessions_ParentSessionId",
                schema: "sinere",
                table: "Sessions",
                column: "ParentSessionId");

            migrationBuilder.CreateIndex(
                name: "IX_QrLoginChallenges_BrowserBindingHash",
                schema: "sinere",
                table: "QrLoginChallenges",
                column: "BrowserBindingHash",
                unique: true);

            migrationBuilder.CreateIndex(
                name: "IX_ExternalIdentities_Issuer_Subject",
                schema: "sinere",
                table: "ExternalIdentities",
                columns: new[] { "Issuer", "Subject" });

            migrationBuilder.CreateIndex(
                name: "IX_ExternalIdentities_ProviderId_Issuer_Subject",
                schema: "sinere",
                table: "ExternalIdentities",
                columns: new[] { "ProviderId", "Issuer", "Subject" },
                unique: true);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropIndex(
                name: "IX_SigningKeys_Use_Active",
                schema: "sinere",
                table: "SigningKeys");

            migrationBuilder.DropIndex(
                name: "IX_Sessions_ParentSessionId",
                schema: "sinere",
                table: "Sessions");

            migrationBuilder.DropIndex(
                name: "IX_QrLoginChallenges_BrowserBindingHash",
                schema: "sinere",
                table: "QrLoginChallenges");

            migrationBuilder.DropIndex(
                name: "IX_ExternalIdentities_Issuer_Subject",
                schema: "sinere",
                table: "ExternalIdentities");

            migrationBuilder.DropIndex(
                name: "IX_ExternalIdentities_ProviderId_Issuer_Subject",
                schema: "sinere",
                table: "ExternalIdentities");

            migrationBuilder.DropColumn(
                name: "ParentSessionId",
                schema: "sinere",
                table: "Sessions");

            migrationBuilder.DropColumn(
                name: "DecoyCodes",
                schema: "sinere",
                table: "QrLoginChallenges");

            migrationBuilder.CreateIndex(
                name: "IX_ExternalIdentities_Issuer_Subject",
                schema: "sinere",
                table: "ExternalIdentities",
                columns: new[] { "Issuer", "Subject" },
                unique: true);
        }
    }
}
