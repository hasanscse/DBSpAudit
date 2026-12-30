using System.Text.Json;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.HttpOverrides;
using DBSpAudit.Data.Contracts;
using DBSpAudit.Data.Implementations;
using DBSpAudit.Service;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddControllersWithViews();
builder.Services.AddHttpContextAccessor();

builder.Services
    .AddAuthentication(CookieAuthenticationDefaults.AuthenticationScheme)
    .AddCookie(o =>
    {
        o.LoginPath = "/Account/SignIn";
        o.AccessDeniedPath = "/Account/SignIn";
        o.ExpireTimeSpan = TimeSpan.FromHours(8);
        o.SlidingExpiration = true;
        o.Events = new CookieAuthenticationEvents
        {
            OnRedirectToAccessDenied = ctx =>
            {
                if (ctx.Request.Headers.XRequestedWith == "XMLHttpRequest" ||
                    ctx.Request.Headers.Accept.ToString().Contains("application/json", StringComparison.OrdinalIgnoreCase))
                {
                    ctx.Response.StatusCode = StatusCodes.Status403Forbidden;
                    ctx.Response.ContentType = "application/json";
                    return ctx.Response.WriteAsync(JsonSerializer.Serialize(new
                    {
                        obj = (object?)null,
                        objError = new[] { "Permission denied. Your role has read-only access for this action." }
                    }));
                }
                ctx.Response.Redirect(ctx.RedirectUri);
                return Task.CompletedTask;
            }
        };
    });

bool useForwarded = builder.Configuration.GetValue<bool>("Audit:UseForwardedHeaders");
if (useForwarded)
{
    builder.Services.Configure<ForwardedHeadersOptions>(o =>
    {
        o.ForwardedHeaders = ForwardedHeaders.XForwardedFor | ForwardedHeaders.XForwardedProto;
        o.KnownIPNetworks.Clear();
        o.KnownProxies.Clear();
    });
}

// Data layer
builder.Services.AddScoped<ISP_Call, SP_Call>();
builder.Services.AddScoped<IUnitOfWork, UnitOfWork>();

// Services
builder.Services.AddScoped<ICommonService, CommonService>();
builder.Services.AddScoped<IAuthService, AuthService>();
builder.Services.AddScoped<IDatabaseService, DatabaseService>();
builder.Services.AddScoped<IAuditService, AuditService>();
builder.Services.AddScoped<ISpAuditLogger>(sp => sp.GetRequiredService<IAuditService>());
builder.Services.AddScoped<IDemoService, DemoService>();

builder.Services.AddHostedService<CollectorBackgroundService>();

var app = builder.Build();

if (builder.Configuration.GetValue("Database:AutoInitializeDefaultDatabase", true))
{
    using var scope = app.Services.CreateScope();
    var db = scope.ServiceProvider.GetRequiredService<IDatabaseService>();
    var logger = scope.ServiceProvider.GetRequiredService<ILogger<Program>>();
    try
    {
        await db.EnsureCentralStoreReadyAsync();
    }
    catch (Exception ex)
    {
        logger.LogWarning(ex, "Central audit store initialization skipped. Verify ConnectionStrings in appsettings.json.");
    }
}

if (useForwarded)
    app.UseForwardedHeaders();

if (!app.Environment.IsDevelopment())
{
    app.UseExceptionHandler("/Home/Error");
    app.UseHsts();
}

app.UseStaticFiles();
app.UseRouting();
app.UseAuthentication();
app.UseAuthorization();

app.MapControllerRoute(
    name: "default",
    pattern: "{controller=Home}/{action=Index}/{id?}");

app.Run();
