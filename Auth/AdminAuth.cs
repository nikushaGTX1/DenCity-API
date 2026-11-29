using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Text;
using System.Text.Json;
using DenCity.Data;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.IdentityModel.Tokens;

namespace DenCity.Auth;

public record AdminCredentials(string PasswordHash);

public class AdminAuth(AppDb db, IConfiguration config)
{
    public const string DocKey = "admin";
    private static readonly PasswordHasher<string> Hasher = new();

    public static SymmetricSecurityKey SigningKey(IConfiguration config) =>
        new(Encoding.UTF8.GetBytes(config["Jwt:Key"]!));

    public async Task<bool> VerifyAsync(string password)
    {
        var creds = await LoadAsync();
        if (creds is null) return false;
        var result = Hasher.VerifyHashedPassword(DocKey, creds.PasswordHash, password);
        if (result == PasswordVerificationResult.SuccessRehashNeeded)
            await SetPasswordAsync(password);
        return result != PasswordVerificationResult.Failed;
    }

    public async Task SetPasswordAsync(string password)
    {
        var json = JsonSerializer.Serialize(new AdminCredentials(Hasher.HashPassword(DocKey, password)));
        var doc = await db.Documents.FindAsync(DocKey);
        if (doc is null) db.Documents.Add(new SiteDocument { Key = DocKey, Json = json });
        else
        {
            doc.Json = json;
            doc.UpdatedAt = DateTime.UtcNow;
        }
        await db.SaveChangesAsync();
    }

    /// <summary>Creates the admin account from Admin:Password on first start.</summary>
    /// <remarks>
    /// Without Admin:Password, a random password is generated and written to the server log
    /// once, so the API can start with no configuration at all.
    /// </remarks>
    public async Task EnsureSeededAsync(ILogger logger)
    {
        if (await db.Documents.AnyAsync(d => d.Key == DocKey)) return;
        var initial = config["Admin:Password"];
        if (string.IsNullOrWhiteSpace(initial))
        {
            initial = Convert.ToBase64String(System.Security.Cryptography.RandomNumberGenerator.GetBytes(12))
                .Replace('+', 'x').Replace('/', 'y').TrimEnd('=');
            logger.LogWarning(
                "No Admin__Password configured. Generated admin password: {Password} — " +
                "set Admin__Password to choose your own, or change it in the admin panel.", initial);
        }
        await SetPasswordAsync(initial);
    }

    public (string Token, DateTime Expires) IssueToken()
    {
        var expires = DateTime.UtcNow.AddHours(12);
        var token = new JwtSecurityToken(
            issuer: "dencity",
            audience: "dencity-admin",
            claims: [new Claim(ClaimTypes.Name, "admin"), new Claim(ClaimTypes.Role, "admin")],
            expires: expires,
            signingCredentials: new SigningCredentials(SigningKey(config), SecurityAlgorithms.HmacSha256));
        return (new JwtSecurityTokenHandler().WriteToken(token), expires);
    }

    private async Task<AdminCredentials?> LoadAsync()
    {
        var doc = await db.Documents.AsNoTracking().FirstOrDefaultAsync(d => d.Key == DocKey);
        return doc is null ? null : JsonSerializer.Deserialize<AdminCredentials>(doc.Json);
    }
}
