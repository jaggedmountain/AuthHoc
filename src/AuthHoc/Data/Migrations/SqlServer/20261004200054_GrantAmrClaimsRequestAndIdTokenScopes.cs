using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace AuthHoc.Data.Migrations.SqlServer
{
    /// <inheritdoc />
    public partial class GrantAmrClaimsRequestAndIdTokenScopes : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<string>(
                name: "Amr",
                table: "Grants",
                type: "nvarchar(256)",
                maxLength: 256,
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "ClaimsRequest",
                table: "Grants",
                type: "nvarchar(max)",
                maxLength: 8192,
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "IdTokenScopes",
                table: "Clients",
                type: "nvarchar(2048)",
                maxLength: 2048,
                nullable: false,
                defaultValue: "");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropColumn(
                name: "Amr",
                table: "Grants");

            migrationBuilder.DropColumn(
                name: "ClaimsRequest",
                table: "Grants");

            migrationBuilder.DropColumn(
                name: "IdTokenScopes",
                table: "Clients");
        }
    }
}
