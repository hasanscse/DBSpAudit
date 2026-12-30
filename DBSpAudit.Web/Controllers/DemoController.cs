using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using DBSpAudit.Service;

namespace DBSpAudit.Web.Controllers;

[Authorize]
public class DemoController(IDatabaseService _db, IDemoService _demo) : AppBaseController
{
    public IActionResult Index() => View();

    [Authorize(Roles = "Admin")]
    [HttpPost]
    public Task<IActionResult> Install(string database) => Run(async () =>
    {
        await _db.InstallDemo(database);
        return true;
    });

    [HttpGet]
    public Task<IActionResult> GetNotes(string database) => Run(async () => await _demo.GetNotes(database));

    [Authorize(Roles = "Admin")]
    [HttpPost]
    public Task<IActionResult> SaveNote(string database, string note) => Run(async () =>
    {
        if (string.IsNullOrWhiteSpace(note)) throw new ArgumentException("Note is required.");
        return await _demo.SaveNote(database, note);
    });

    [Authorize(Roles = "Admin")]
    [HttpPost]
    public Task<IActionResult> DeleteNote(string database, string id) => Run(async () => await _demo.DeleteNote(database, id));

    [Authorize(Roles = "Admin")]
    [HttpPost]
    public Task<IActionResult> FailTest(string database) => Run(async () => await _demo.FailTest(database));
}
