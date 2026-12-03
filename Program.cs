using System.Threading.RateLimiting;
using DenCity.Auth;
using DenCity.Data;
using DenCity.Endpoints;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.HttpOverrides;
using Microsoft.EntityFrameworkCore;
using Microsoft.IdentityModel.Tokens;

var builder = WebApplication.CreateBuilder(args);
var config = builder.Configuration;

// ---------- database ----------
// Empty connection string: local SQLite file. Otherwise PostgreSQL
// (accepts both "Host=...;" and "postgres://user:pass@host/db" forms).
var conn = config.GetConnectionString("Default");
builder.Services.AddDbContext<AppDb>(o =>
{
    if (string.IsNullOrWhiteSpace(conn)) o.UseSqlite("Data Source=dencity.db");
    else o.UseNpgsql(ToNpgsql(conn));
});

// ---------- auth ----------
// Without a configured key, generate a random one per process. Admin sessions then
// end when the server restarts, which only means logging in again.
var jwtKey = config["Jwt:Key"];
if (string.IsNullOrWhiteSpace(jwtKey) || jwtKey.Length < 32)
    config["Jwt:Key"] = Convert.ToBase64String(System.Security.Cryptography.RandomNumberGenerator.GetBytes(48));

builder.Services.AddScoped<AdminAuth>();
builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
    .AddJwtBearer(o => o.TokenValidationParameters = new TokenValidationParameters
    {
        ValidIssuer = "dencity",
        ValidAudience = "dencity-admin",
        IssuerSigningKey = AdminAuth.SigningKey(config),
        ClockSkew = TimeSpan.FromMinutes(1),
    });
builder.Services.AddAuthorization();

// ---------- rate limit (login brute force) ----------
builder.Services.AddRateLimiter(o =>
{
    o.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
    // Hard cap across all clients. The per-IP policy below relies on X-Forwarded-For,
    // which a client can spoof (proxy addresses on hosts like Railway are not fixed),
    // so this global limit is what actually bounds password guessing.
    o.GlobalLimiter = PartitionedRateLimiter.Create<HttpContext, string>(http =>
        http.Request.Path.StartsWithSegments("/api/auth/login")
            ? RateLimitPartition.GetFixedWindowLimiter("login-all",
                _ => new FixedWindowRateLimiterOptions { PermitLimit = 20, Window = TimeSpan.FromMinutes(1) })
            : RateLimitPartition.GetNoLimiter("none"));
    o.AddPolicy("login", http => RateLimitPartition.GetFixedWindowLimiter(
        http.Connection.RemoteIpAddress?.ToString() ?? "unknown",
        _ => new FixedWindowRateLimiterOptions { PermitLimit = 5, Window = TimeSpan.FromMinutes(1) }));
});

// ---------- CORS ----------
// Cors:Origins = optional comma-separated list, e.g. "https://dencity.ge,https://www.dencity.ge".
// When unset, any origin may call the API. That is safe here because the API uses no
// cookies: admin calls need a bearer token that only the logged-in admin page holds, and
// browsers never attach it to cross-site requests. Public reads are public anyway.
var origins = (config["Cors:Origins"] ?? "")
    .Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
builder.Services.AddCors(o => o.AddDefaultPolicy(p =>
{
    if (origins.Length > 0) p.WithOrigins(origins);
    else p.AllowAnyOrigin();
    p.AllowAnyHeader().AllowAnyMethod();
}));

builder.Services.Configure<ForwardedHeadersOptions>(o =>
{
    o.ForwardedHeaders = ForwardedHeaders.XForwardedFor | ForwardedHeaders.XForwardedProto;
    o.KnownIPNetworks.Clear();
    o.KnownProxies.Clear();
});
builder.Services.Configure<Microsoft.AspNetCore.Http.Features.FormOptions>(o =>
    o.MultipartBodyLengthLimit = 10 * 1024 * 1024);
builder.Services.AddOpenApi();

// Railway and similar hosts pass the port in $PORT.
var port = Environment.GetEnvironmentVariable("PORT");
if (!string.IsNullOrEmpty(port)) builder.WebHost.UseUrls($"http://0.0.0.0:{port}");

var app = builder.Build();

using (var scope = app.Services.CreateScope())
{
    var db = scope.ServiceProvider.GetRequiredService<AppDb>();
    await db.Database.EnsureCreatedAsync();
    await scope.ServiceProvider.GetRequiredService<AdminAuth>().EnsureSeededAsync(app.Logger);
}

app.UseForwardedHeaders();
if (app.Environment.IsDevelopment()) app.MapOpenApi();
app.UseCors();
app.UseRateLimiter();
app.UseAuthentication();
app.UseAuthorization();
app.MapSiteEndpoints();

app.Run();

static string ToNpgsql(string s)
{
    if (!s.StartsWith("postgres://") && !s.StartsWith("postgresql://")) return s;
    var uri = new Uri(s);
    var userInfo = uri.UserInfo.Split(':', 2);
    var dbName = uri.AbsolutePath.TrimStart('/');
    var port = uri.Port > 0 ? uri.Port : 5432;
    // Railway's private network (*.railway.internal) is already encrypted between services and its
    // Postgres offers no TLS there; every other host must use TLS (no silent cleartext fallback).
    var sslMode = uri.Host.EndsWith(".railway.internal", StringComparison.OrdinalIgnoreCase) ? "Disable" : "Require";
    return $"Host={uri.Host};Port={port};Database={dbName};Username={Uri.UnescapeDataString(userInfo[0])};" +
           $"Password={(userInfo.Length > 1 ? Uri.UnescapeDataString(userInfo[1]) : "")};SSL Mode={sslMode}";
}
