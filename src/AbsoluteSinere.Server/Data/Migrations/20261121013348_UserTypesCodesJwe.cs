using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace AbsoluteSinere.Data.Migrations
{
    /// <inheritdoc />
    public partial class UserTypesCodesJwe : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<string>(
                name: "UserType",
                schema: "sinere",
                table: "Users",
                type: "nvarchar(32)",
                maxLength: 32,
                nullable: false,
                defaultValue: "AppUser");

            migrationBuilder.AddColumn<bool>(
                name: "IdTokenEncryptionEnabled",
                schema: "sinere",
                table: "OAuthClients",
                type: "bit",
                nullable: false,
                defaultValue: false);

            migrationBuilder.AddColumn<string>(
                name: "ProvisionUserType",
                schema: "sinere",
                table: "FederationProviders",
                type: "nvarchar(32)",
                maxLength: 32,
                nullable: false,
                defaultValue: "AppUser");

            migrationBuilder.AddColumn<string>(
                name: "Code",
                schema: "sinere",
                table: "AuditEvents",
                type: "nvarchar(16)",
                maxLength: 16,
                nullable: true);

            migrationBuilder.AddColumn<bool>(
                name: "AccessTokenEncryptionEnabled",
                schema: "sinere",
                table: "Applications",
                type: "bit",
                nullable: false,
                defaultValue: false);

            migrationBuilder.AddColumn<string>(
                name: "AccessTokenEncryptionJwk",
                schema: "sinere",
                table: "Applications",
                type: "nvarchar(max)",
                maxLength: 8000,
                nullable: true);

            migrationBuilder.CreateIndex(
                name: "IX_Users_UserType_Status",
                schema: "sinere",
                table: "Users",
                columns: new[] { "UserType", "Status" });

            migrationBuilder.CreateIndex(
                name: "IX_AuditEvents_Code_Timestamp",
                schema: "sinere",
                table: "AuditEvents",
                columns: new[] { "Code", "Timestamp" });

            // Existing holders of platform roles become IdP users so administrators keep access.
            migrationBuilder.Sql(@"UPDATE u SET u.[UserType] = N'IdpUser' FROM [sinere].[Users] u
WHERE EXISTS (SELECT 1 FROM [sinere].[PrincipalRoles] r WHERE r.[PrincipalType] = N'User' AND r.[PrincipalId] = u.[Id]
  AND r.[RoleId] IN ('5a1e0000-0000-4000-8000-000000000011', '5a1e0000-0000-4000-8000-000000000012'));");
            // Existing encryption keys stay active.
            migrationBuilder.Sql(@"UPDATE [sinere].[OAuthClients] SET [IdTokenEncryptionEnabled] = 1 WHERE [IdTokenEncryptionJwk] IS NOT NULL;");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropIndex(
                name: "IX_Users_UserType_Status",
                schema: "sinere",
                table: "Users");

            migrationBuilder.DropIndex(
                name: "IX_AuditEvents_Code_Timestamp",
                schema: "sinere",
                table: "AuditEvents");

            migrationBuilder.DropColumn(
                name: "UserType",
                schema: "sinere",
                table: "Users");

            migrationBuilder.DropColumn(
                name: "IdTokenEncryptionEnabled",
                schema: "sinere",
                table: "OAuthClients");

            migrationBuilder.DropColumn(
                name: "ProvisionUserType",
                schema: "sinere",
                table: "FederationProviders");

            migrationBuilder.DropColumn(
                name: "Code",
                schema: "sinere",
                table: "AuditEvents");

            migrationBuilder.DropColumn(
                name: "AccessTokenEncryptionEnabled",
                schema: "sinere",
                table: "Applications");

            migrationBuilder.DropColumn(
                name: "AccessTokenEncryptionJwk",
                schema: "sinere",
                table: "Applications");
        }
    }
}
