using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace DBSpAudit.Web.Controllers;

public abstract class AppBaseController : Controller
{
    protected async Task<IActionResult> Run(Func<Task<object?>> action)
    {
        try
        {
            return Json(new { obj = await action(), objError = Array.Empty<string>() });
        }
        catch (Exception ex)
        {
            return Json(new { obj = (object?)null, objError = new[] { ex.Message } });
        }
    }
}

public class HomeController : Controller
{
    [Authorize]
    public IActionResult Index() => RedirectToAction("Dashboard", "Audit");

    [ResponseCache(Duration = 0, Location = ResponseCacheLocation.None, NoStore = true)]
    public IActionResult Error() => View();
}
