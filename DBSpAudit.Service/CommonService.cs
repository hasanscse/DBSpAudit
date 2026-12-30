using System.Security.Claims;
using Microsoft.AspNetCore.Http;

namespace DBSpAudit.Service;

public interface ICommonService
{
    string GetComcod();
    string GetUserId();
    string GetEmpId();
    string GetTerminalId();
    string GetSessionId();
    string GetRole();
}

public class CommonService(IHttpContextAccessor http) : ICommonService
{
    private string Claim(string type) => http.HttpContext?.User.FindFirst(type)?.Value ?? "";

    public string GetComcod() => Claim("comcod");
    public string GetUserId() => Claim("userid");
    public string GetEmpId() => Claim("empid");
    public string GetTerminalId() => Claim("terminal");
    public string GetSessionId() => Claim("sessionid");
    public string GetRole() => Claim(ClaimTypes.Role);
}
