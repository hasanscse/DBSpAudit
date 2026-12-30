using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using DBSpAudit.Entity;
using DBSpAudit.Service;

namespace DBSpAudit.Web.Controllers;

[Authorize(Roles = "Admin")]
public class AdminController(IAuthService _auth) : AppBaseController
{
    public IActionResult Users() => View();

    [HttpGet]
    public Task<IActionResult> GetUsers() => Run(async () => await _auth.GetUsersAsync());

    [HttpPost]
    public Task<IActionResult> SaveUser([FromBody] ESaveUserRequest req) => Run(async () =>
    {
        await _auth.SaveUserAsync(req);
        return true;
    });
}

[Authorize]
public class HelpController : Controller
{
    public IActionResult Viewer() => View();
}
