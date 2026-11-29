using Microsoft.EntityFrameworkCore;

namespace DenCity.Data;

/// <summary>
/// A named JSON document (site content, settings, gallery, images, admin credentials).
/// The site is small and edited by one person, so whole-document storage keeps the
/// schema stable while the admin panel evolves.
/// </summary>
public class SiteDocument
{
    public string Key { get; set; } = "";
    public string Json { get; set; } = "{}";
    public DateTime UpdatedAt { get; set; } = DateTime.UtcNow;
}

/// <summary>
/// Uploaded image. Bytes live in the database so they survive redeploys on hosts
/// with an ephemeral filesystem (Render, Railway, etc.).
/// </summary>
public class MediaFile
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string FileName { get; set; } = "";
    public string ContentType { get; set; } = "";
    public byte[] Data { get; set; } = [];
    public long Size { get; set; }
    public DateTime CreatedAt { get; set; } = DateTime.UtcNow;
}

public class AppDb(DbContextOptions<AppDb> options) : DbContext(options)
{
    public DbSet<SiteDocument> Documents => Set<SiteDocument>();
    public DbSet<MediaFile> Media => Set<MediaFile>();

    protected override void OnModelCreating(ModelBuilder b)
    {
        b.Entity<SiteDocument>(e =>
        {
            e.HasKey(x => x.Key);
            e.Property(x => x.Key).HasMaxLength(64);
        });
        b.Entity<MediaFile>(e =>
        {
            e.HasKey(x => x.Id);
            e.Property(x => x.FileName).HasMaxLength(255);
            e.Property(x => x.ContentType).HasMaxLength(100);
        });
    }
}
