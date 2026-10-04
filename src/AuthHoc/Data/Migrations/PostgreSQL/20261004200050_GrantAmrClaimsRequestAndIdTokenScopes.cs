using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace AuthHoc.Data.Migrations.PostgreSQL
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
                type: "character varying(256)",
                maxLength: 256,
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "ClaimsRequest",
                table: "Grants",
                type: "character varying(8192)",
                maxLength: 8192,
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "IdTokenScopes",
                table: "Clients",
                type: "character varying(2048)",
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
