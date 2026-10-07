using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace AuthHoc.Data.Migrations.SqlServer
{
    /// <inheritdoc />
    public partial class ResourceSeedManaged : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<bool>(
                name: "SeedManaged",
                table: "Resources",
                type: "bit",
                nullable: false,
                defaultValue: false);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropColumn(
                name: "SeedManaged",
                table: "Resources");
        }
    }
}
