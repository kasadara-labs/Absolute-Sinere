using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace AbsoluteSinere.Data.Migrations
{
    /// <inheritdoc />
    public partial class SecurityHardening : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<bool>(
                name: "EmailVerified",
                schema: "sinere",
                table: "Users",
                type: "bit",
                nullable: false,
                defaultValue: false);

            migrationBuilder.AddColumn<bool>(
                name: "TrustEmailWithoutVerification",
                schema: "sinere",
                table: "FederationProviders",
                type: "bit",
                nullable: false,
                defaultValue: false);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropColumn(
                name: "EmailVerified",
                schema: "sinere",
                table: "Users");

            migrationBuilder.DropColumn(
                name: "TrustEmailWithoutVerification",
                schema: "sinere",
                table: "FederationProviders");
        }
    }
}
