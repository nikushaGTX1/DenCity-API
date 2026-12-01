using System.Text.Json;
using System.Text.Json.Nodes;
using DenCity.Auth;
using DenCity.Data;
using Microsoft.EntityFrameworkCore;

namespace DenCity.Endpoints;

public static class SiteEndpoints
{
    /// <summary>Documents the public site reads and the admin may overwrite.</summary>
    private static readonly HashSet<string> PublicDocs = ["content", "settings", "gallery", "images", "prices", "results", "doctors"];

    private const int MaxDocBytes = 512 * 1024;
    private const int MaxImageBytes = 8 * 1024 * 1024;

    public record LoginRequest(string Password);
    public record PasswordRequest(string Current, string Next);

    public static void MapSiteEndpoints(this WebApplication app)
    {
        var api = app.MapGroup("/api");

        api.MapGet("/health", () => Results.Ok(new { ok = true }));

        // ---------- public ----------
        api.MapGet("/site", async (AppDb db, HttpContext http) =>
        {
            var docs = await db.Documents.AsNoTracking()
                .Where(d => PublicDocs.Contains(d.Key))
                .ToListAsync();
            var result = new JsonObject();
            foreach (var d in docs) result[d.Key] = JsonNode.Parse(d.Json);
            http.Response.Headers.CacheControl = "no-cache";
            return Results.Json(result);
        });

        api.MapGet("/media/{id:guid}", async (Guid id, AppDb db, HttpContext http) =>
        {
            var file = await db.Media.AsNoTracking().FirstOrDefaultAsync(m => m.Id == id);
            if (file is null) return Results.NotFound();
            // Ids are never reused, so the bytes behind a URL never change.
            http.Response.Headers.CacheControl = "public, max-age=31536000, immutable";
            return Results.File(file.Data, file.ContentType);
        });

        api.MapPost("/auth/login", async (LoginRequest req, AdminAuth auth) =>
        {
            if (string.IsNullOrEmpty(req.Password) || !await auth.VerifyAsync(req.Password))
                return Results.Problem("Wrong password", statusCode: 401);
            var (token, expires) = auth.IssueToken();
            return Results.Ok(new { token, expires });
        }).RequireRateLimiting("login");

        // ---------- admin ----------
        var admin = api.MapGroup("/admin").RequireAuthorization();

        admin.MapPut("/site/{key}", async (string key, HttpRequest req, AppDb db) =>
        {
            if (!PublicDocs.Contains(key)) return Results.NotFound();
            using var reader = new StreamReader(req.Body);
            var body = await reader.ReadToEndAsync();
            if (body.Length > MaxDocBytes) return Results.Problem("Document too large", statusCode: 413);

            JsonNode? node;
            try { node = JsonNode.Parse(body); }
            catch (JsonException) { return Results.Problem("Invalid JSON", statusCode: 400); }
            if (node is null) return Results.Problem("Empty document", statusCode: 400);

            var json = node.ToJsonString();
            var doc = await db.Documents.FindAsync(key);
            if (doc is null) db.Documents.Add(new SiteDocument { Key = key, Json = json });
            else
            {
                doc.Json = json;
                doc.UpdatedAt = DateTime.UtcNow;
            }
            await db.SaveChangesAsync();
            return Results.NoContent();
        });

        admin.MapGet("/media", async (AppDb db) =>
            await db.Media.AsNoTracking()
                .OrderByDescending(m => m.CreatedAt)
                .Select(m => new { m.Id, url = $"/api/media/{m.Id}", m.FileName, m.Size, m.CreatedAt })
                .ToListAsync());

        admin.MapPost("/media", async (IFormFile file, AppDb db) =>
        {
            if (file.Length == 0) return Results.Problem("Empty file", statusCode: 400);
            if (file.Length > MaxImageBytes) return Results.Problem("Image larger than 8 MB", statusCode: 413);

            using var ms = new MemoryStream();
            await file.CopyToAsync(ms);
            var bytes = ms.ToArray();
            var type = DetectImageType(bytes);
            if (type is null) return Results.Problem("Only JPEG, PNG, WebP or GIF images are allowed", statusCode: 415);

            var media = new MediaFile
            {
                FileName = Path.GetFileName(file.FileName),
                ContentType = type,
                Data = bytes,
                Size = bytes.LongLength,
            };
            db.Media.Add(media);
            await db.SaveChangesAsync();
            return Results.Ok(new { media.Id, url = $"/api/media/{media.Id}", media.FileName, media.Size, media.CreatedAt });
        }).DisableAntiforgery();

        admin.MapDelete("/media/{id:guid}", async (Guid id, AppDb db) =>
        {
            var deleted = await db.Media.Where(m => m.Id == id).ExecuteDeleteAsync();
            return deleted == 0 ? Results.NotFound() : Results.NoContent();
        });

        admin.MapPost("/password", async (PasswordRequest req, AdminAuth auth) =>
        {
            if (!await auth.VerifyAsync(req.Current))
                return Results.Problem("Current password is wrong", statusCode: 400);
            if (string.IsNullOrWhiteSpace(req.Next) || req.Next.Length < 8)
                return Results.Problem("New password must be at least 8 characters", statusCode: 400);
            await auth.SetPasswordAsync(req.Next);
            return Results.NoContent();
        });
    }

    /// <summary>Content type from magic bytes; the client-sent type is not trusted.</summary>
    private static string? DetectImageType(byte[] b)
    {
        if (b.Length < 12) return null;
        if (b[0] == 0xFF && b[1] == 0xD8 && b[2] == 0xFF) return "image/jpeg";
        if (b[0] == 0x89 && b[1] == 0x50 && b[2] == 0x4E && b[3] == 0x47) return "image/png";
        if (b[0] == 'G' && b[1] == 'I' && b[2] == 'F') return "image/gif";
        if (b[0] == 'R' && b[1] == 'I' && b[2] == 'F' && b[3] == 'F' &&
            b[8] == 'W' && b[9] == 'E' && b[10] == 'B' && b[11] == 'P') return "image/webp";
        return null;
    }
}
