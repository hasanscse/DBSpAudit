using System.Net;
using System.Security.Claims;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using DBSpAudit.Service;

namespace DBSpAudit.Web.Controllers;

public class AccountController(IAuthService _auth) : Controller
{
    [HttpGet]
    public IActionResult Login(string? returnUrl = null) => RedirectToAction(nameof(SignIn), new { returnUrl });

    [HttpGet]
    public IActionResult SignIn(string? returnUrl = null)
    {
        if (User.Identity?.IsAuthenticated == true)
            return RedirectToAction("Index", "Home");

        ViewBag.ReturnUrl = returnUrl;
        return View();
    }

    [HttpPost]
    public async Task<IActionResult> SignIn(string username, string password, bool changePasswordAfter = false, string? returnUrl = null)
    {
        ViewBag.ReturnUrl = returnUrl;
        if (string.IsNullOrWhiteSpace(username) || string.IsNullOrWhiteSpace(password))
        {
            ViewBag.Error = "Username and password are required.";
            return View();
        }

        try
        {
            var user = await _auth.AuthenticateAsync(username, password);
            if (user == null)
            {
                ViewBag.Error = "Invalid username or password, or account is inactive.";
                return View();
            }

            var ip = HttpContext.Connection.RemoteIpAddress;
            string ipText = ip == null ? "127.0.0.1" : (IPAddress.IsLoopback(ip) ? "127.0.0.1" : (ip.IsIPv4MappedToIPv6 ? ip.MapToIPv4().ToString() : ip.ToString()));

            var claims = new List<Claim>
            {
                new("userid", user.username),
                new("fullname", user.fullName),
                new("comcod", user.comcod),
                new("empid", string.IsNullOrWhiteSpace(user.empId) ? user.username : user.empId),
                new("terminal", Environment.MachineName),
                new("clientip", ipText),
                new("sessionid", Guid.NewGuid().ToString("N")),
                new(ClaimTypes.Name, user.username),
                new(ClaimTypes.Role, user.roleName)
            };

            var identity = new ClaimsIdentity(claims, CookieAuthenticationDefaults.AuthenticationScheme);
            await HttpContext.SignInAsync(CookieAuthenticationDefaults.AuthenticationScheme, new ClaimsPrincipal(identity));

            if (changePasswordAfter || user.mustChangePassword)
                return RedirectToAction(nameof(ChangePassword));

            if (!string.IsNullOrEmpty(returnUrl) && Url.IsLocalUrl(returnUrl))
                return Redirect(returnUrl);

            return RedirectToAction("Index", "Home");
        }
        catch (Exception ex)
        {
            ViewBag.Error = "Cannot connect to database to verify credentials: " + ex.Message;
            return View();
        }
    }

    [Authorize]
    [HttpGet]
    public IActionResult ChangePassword() => View();

    [Authorize]
    [HttpPost]
    public async Task<IActionResult> ChangePassword(string currentPassword, string newPassword, string confirmPassword)
    {
        if (newPassword != confirmPassword)
        {
            ViewBag.Error = "New password and confirmation do not match.";
            return View();
        }

        try
        {
            string username = User.Identity?.Name ?? "";
            bool ok = await _auth.ChangePasswordAsync(username, currentPassword, newPassword);
            if (!ok)
            {
                ViewBag.Error = "Current password is incorrect.";
                return View();
            }

            ViewBag.Success = "Password updated successfully.";
            return View();
        }
        catch (Exception ex)
        {
            ViewBag.Error = ex.Message;
            return View();
        }
    }

    [Authorize]
    [HttpPost]
    public async Task<IActionResult> ChangePasswordAjax(string currentPassword, string newPassword, string confirmPassword)
    {
        try
        {
            if (newPassword != confirmPassword)
                throw new ArgumentException("New password and confirmation do not match.");

            string username = User.Identity?.Name ?? "";
            bool ok = await _auth.ChangePasswordAsync(username, currentPassword, newPassword);
            if (!ok)
                throw new ArgumentException("Current password is incorrect.");

            return Json(new { obj = true, objError = Array.Empty<string>() });
        }
        catch (Exception ex)
        {
            return Json(new { obj = (object?)null, objError = new[] { ex.Message } });
        }
    }

    [HttpPost]
    public async Task<IActionResult> Logout()
    {
        await HttpContext.SignOutAsync(CookieAuthenticationDefaults.AuthenticationScheme);
        return RedirectToAction(nameof(SignIn));
    }
}
