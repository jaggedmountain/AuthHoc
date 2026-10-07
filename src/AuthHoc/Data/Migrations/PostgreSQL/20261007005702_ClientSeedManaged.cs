using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace AuthHoc.Data.Migrations.PostgreSQL
{
    /// <inheritdoc />
    public partial class ClientSeedManaged : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<bool>(
                name: "SeedManaged",
                table: "Clients",
                type: "boolean",
                nullable: false,
                defaultValue: false);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropColumn(
                name: "SeedManaged",
                table: "Clients");
        }
    }
}
