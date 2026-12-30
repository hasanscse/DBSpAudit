using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using DBSpAudit.Entity;
using DBSpAudit.Service;

namespace DBSpAudit.Web.Controllers;

[Authorize]
public class AuditController(IDatabaseService _db, IAuditService _audit) : AppBaseController
{
    public IActionResult Index() => RedirectToAction(nameof(Dashboard));
    public IActionResult Dashboard() => View();

    public IActionResult Changes(string? search = null, string? show = null)
    {
        ViewBag.InitialSearch = search ?? "";
        ViewBag.InitialShow = show ?? "";
        return View();
    }

    public IActionResult Inspect(string? db = null, string? schema = "dbo", string? name = null, long auditId = 0, int baseVersion = -1, int targetVersion = 0)
    {
        ViewBag.Db = db ?? "";
        ViewBag.Schema = schema ?? "dbo";
        ViewBag.Name = name ?? "";
        ViewBag.AuditId = auditId;
        ViewBag.BaseVersion = baseVersion;
        ViewBag.TargetVersion = targetVersion;
        return View();
    }

    public IActionResult Calls() => View();
    public IActionResult Procedures() => View();
    public IActionResult Computers() => View();

    [HttpGet]
    public Task<IActionResult> GetDatabases() => Run(async () => await _db.GetDatabases());

    [HttpGet]
    public Task<IActionResult> GetStatus(string? database) => Run(async () => await _db.GetStatus(database));

    [HttpGet]
    public Task<IActionResult> GetDashboard([FromQuery] EAuditFilter filter) => Run(async () => await _audit.GetDashboard(filter));

    [HttpGet]
    public Task<IActionResult> GetChangeLog([FromQuery] EAuditFilter filter) => Run(async () => await _audit.GetChangeLog(filter));

    [HttpGet]
    public Task<IActionResult> GetSummary(string database) => Run(async () => await _audit.GetSummary(database));

    [HttpGet]
    public Task<IActionResult> GetProcedures([FromQuery] EAuditFilter filter) => Run(async () => await _audit.GetProcedures(filter));

    [HttpGet]
    public Task<IActionResult> GetLogs([FromQuery] EAuditFilter filter) => Run(async () => await _audit.GetLogs(filter));

    [HttpGet]
    public Task<IActionResult> GetVersions(string database, string schema, string name) =>
        Run(async () => await _audit.GetVersions(database, schema, name));

    [HttpGet]
    public Task<IActionResult> CompareVersions(string database, string schema, string name, int baseVersion, int targetVersion) =>
        Run(async () => await _audit.CompareVersions(database, schema, name, baseVersion, targetVersion));

    [HttpGet]
    public Task<IActionResult> InspectObject(string database, string schema, string name, long auditId = 0, int baseVersion = -1, int targetVersion = 0) =>
        Run(async () => await _audit.InspectObject(database, schema, name, auditId, baseVersion, targetVersion));

    [HttpGet]
    public Task<IActionResult> GetDefinition(string database, string schema, string name) =>
        Run(async () => await _audit.GetDefinition(database, schema, name));

    [HttpGet]
    public Task<IActionResult> GetComputers(string database = "__ALL__", bool onlyUnassigned = false) =>
        Run(async () => await _audit.GetComputers(database, onlyUnassigned));

    [HttpGet]
    public Task<IActionResult> GlobalSearch(string database, string q) =>
        Run(async () => await _audit.GlobalSearch(database, q));

    [HttpPost]
    public Task<IActionResult> PulseCollector() => Run(async () =>
    {
        await _db.PulseCollectorAsync();
        var (running, last) = await _db.GetCollectorStatusAsync();
        return new { running, lastChecked = last };
    });

    [Authorize(Roles = "Admin")]
    [HttpPost]
    public Task<IActionResult> Install(string database) => Run(async () =>
    {
        await _db.InstallAudit(database);
        return await _db.GetStatus(database);
    });

    [Authorize(Roles = "Admin")]
    [HttpPost]
    public Task<IActionResult> SetTrigger(string database, bool enable) => Run(async () =>
    {
        await _db.SetTrigger(database, enable);
        return await _db.GetStatus(database);
    });

    [Authorize(Roles = "Admin")]
    [HttpPost]
    public Task<IActionResult> SaveComputerMapping([FromBody] EComputerMapRequest req) => Run(async () =>
    {
        await _audit.SaveComputerMapping(req, User.Identity?.Name ?? "admin");
        return true;
    });
}
