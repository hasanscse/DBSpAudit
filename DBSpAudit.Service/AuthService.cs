using System.Data;
using System.Security.Cryptography;
using Microsoft.Data.SqlClient;
using Microsoft.Extensions.Configuration;
using DBSpAudit.Entity;

namespace DBSpAudit.Service;

public interface IAuthService
{
    Task EnsureDefaultUsersAsync(string? connectionString = null);
    Task<EAppUser?> AuthenticateAsync(string username, string password);
    Task<bool> ChangePasswordAsync(string username, string currentPassword, string newPassword);
    Task<List<EAppUser>> GetUsersAsync();
    Task SaveUserAsync(ESaveUserRequest req);
}

public static class PasswordHasher
{
    private const int SaltSize = 16;
    private const int KeySize = 32;
    private const int Iterations = 100_000;

    public static string Hash(string password)
    {
        byte[] salt = RandomNumberGenerator.GetBytes(SaltSize);
        byte[] key = Rfc2898DeriveBytes.Pbkdf2(password, salt, Iterations, HashAlgorithmName.SHA256, KeySize);
        return $"v1.{Iterations}.{Convert.ToBase64String(salt)}.{Convert.ToBase64String(key)}";
    }

    public static bool Verify(string? password, string? storedHash)
    {
        if (string.IsNullOrEmpty(password) || string.IsNullOrWhiteSpace(storedHash)) return false;
        var parts = storedHash.Split('.');
        if (parts.Length != 4 || parts[0] != "v1" || !int.TryParse(parts[1], out int iter))
            return false;

        byte[] salt = Convert.FromBase64String(parts[2]);
        byte[] expected = Convert.FromBase64String(parts[3]);
        byte[] actual = Rfc2898DeriveBytes.Pbkdf2(password, salt, iter, HashAlgorithmName.SHA256, expected.Length);
        return CryptographicOperations.FixedTimeEquals(actual, expected);
    }
}

public class AuthService(IConfiguration _config) : IAuthService
{
    private string DefaultCs =>
        _config.GetConnectionString("DefaultConnection")
        ?? throw new InvalidOperationException("Connection string 'DefaultConnection' not found.");

    public async Task EnsureDefaultUsersAsync(string? connectionString = null)
    {
        string cs = connectionString ?? DefaultCs;
        await using var con = new SqlConnection(cs);
        await con.OpenAsync();

        await using (var chk = new SqlCommand("SELECT COUNT(*) FROM dbo.APP_USER", con))
        {
            if (Convert.ToInt32(await chk.ExecuteScalarAsync()) > 0)
                return;
        }

        var seeds = new[]
        {
            ("admin",  "Admin@123",  "Audit Administrator", "Admin",  "EMP-001", "1001"),
            ("viewer", "Viewer@123", "SQL Audit Viewer",    "Viewer", "EMP-002", "1001")
        };

        const string insertSql = @"
INSERT INTO dbo.APP_USER (Username, PasswordHash, FullName, RoleName, EmpId, ComCod, IsActive, MustChangePassword)
VALUES (@u, @h, @n, @r, @e, @c, 1, 0)";

        foreach (var (u, p, n, r, e, c) in seeds)
        {
            await using var cmd = new SqlCommand(insertSql, con);
            cmd.Parameters.AddWithValue("@u", u);
            cmd.Parameters.AddWithValue("@h", PasswordHasher.Hash(p));
            cmd.Parameters.AddWithValue("@n", n);
            cmd.Parameters.AddWithValue("@r", r);
            cmd.Parameters.AddWithValue("@e", e);
            cmd.Parameters.AddWithValue("@c", c);
            await cmd.ExecuteNonQueryAsync();
        }
    }

    public async Task<EAppUser?> AuthenticateAsync(string username, string password)
    {
        await using var con = new SqlConnection(DefaultCs);
        await con.OpenAsync();

        const string sql = @"
SELECT UserId, Username, PasswordHash, FullName, RoleName, ISNULL(EmpId,N'') AS EmpId,
       ComCod, IsActive, MustChangePassword, LastLoginAt
FROM dbo.APP_USER WHERE Username = @u";

        await using var cmd = new SqlCommand(sql, con);
        cmd.Parameters.AddWithValue("@u", username.Trim());

        EAppUser? user = null;
        string hash = "";
        await using (var r = await cmd.ExecuteReaderAsync())
        {
            if (await r.ReadAsync())
            {
                bool active = r.GetBoolean(r.GetOrdinal("IsActive"));
                if (!active) return null;

                hash = r.GetString(r.GetOrdinal("PasswordHash"));
                user = MapUser(r);
            }
        }

        if (user == null || !PasswordHasher.Verify(password, hash))
            return null;

        await using var upd = new SqlCommand("UPDATE dbo.APP_USER SET LastLoginAt = SYSDATETIME() WHERE UserId = @id", con);
        upd.Parameters.AddWithValue("@id", user.userId);
        await upd.ExecuteNonQueryAsync();

        return user;
    }

    public async Task<bool> ChangePasswordAsync(string username, string currentPassword, string newPassword)
    {
        if (string.IsNullOrWhiteSpace(newPassword) || newPassword.Length < 6)
            throw new ArgumentException("New password must be at least 6 characters.");

        await using var con = new SqlConnection(DefaultCs);
        await con.OpenAsync();

        string? currentHash = null;
        await using (var cmd = new SqlCommand("SELECT PasswordHash FROM dbo.APP_USER WHERE Username = @u AND IsActive = 1", con))
        {
            cmd.Parameters.AddWithValue("@u", username.Trim());
            currentHash = Convert.ToString(await cmd.ExecuteScalarAsync());
        }

        if (string.IsNullOrEmpty(currentHash) || !PasswordHasher.Verify(currentPassword, currentHash))
            return false;

        await using (var upd = new SqlCommand("UPDATE dbo.APP_USER SET PasswordHash = @h, MustChangePassword = 0 WHERE Username = @u", con))
        {
            upd.Parameters.AddWithValue("@h", PasswordHasher.Hash(newPassword));
            upd.Parameters.AddWithValue("@u", username.Trim());
            await upd.ExecuteNonQueryAsync();
        }
        return true;
    }

    public async Task<List<EAppUser>> GetUsersAsync()
    {
        var list = new List<EAppUser>();
        await using var con = new SqlConnection(DefaultCs);
        await con.OpenAsync();

        const string sql = @"
SELECT UserId, Username, FullName, RoleName, ISNULL(EmpId,N'') AS EmpId,
       ComCod, IsActive, MustChangePassword, LastLoginAt
FROM dbo.APP_USER ORDER BY UserId";

        await using var cmd = new SqlCommand(sql, con);
        await using var r = await cmd.ExecuteReaderAsync();
        while (await r.ReadAsync())
            list.Add(MapUser(r));

        return list;
    }

    public async Task SaveUserAsync(ESaveUserRequest req)
    {
        if (string.IsNullOrWhiteSpace(req.username) || string.IsNullOrWhiteSpace(req.fullName))
            throw new ArgumentException("Username and full name are required.");

        string role = req.roleName is "Admin" or "Viewer" ? req.roleName : "Viewer";

        await using var con = new SqlConnection(DefaultCs);
        await con.OpenAsync();

        if (req.userId <= 0)
        {
            if (string.IsNullOrWhiteSpace(req.password) || req.password.Length < 6)
                throw new ArgumentException("Initial password must be at least 6 characters.");

            const string ins = @"
INSERT INTO dbo.APP_USER (Username, PasswordHash, FullName, RoleName, EmpId, ComCod, IsActive, MustChangePassword)
VALUES (@u, @h, @n, @r, @e, @c, @a, @m)";
            await using var cmd = new SqlCommand(ins, con);
            cmd.Parameters.AddWithValue("@u", req.username.Trim());
            cmd.Parameters.AddWithValue("@h", PasswordHasher.Hash(req.password));
            cmd.Parameters.AddWithValue("@n", req.fullName.Trim());
            cmd.Parameters.AddWithValue("@r", role);
            cmd.Parameters.AddWithValue("@e", (req.empId ?? "").Trim());
            cmd.Parameters.AddWithValue("@c", string.IsNullOrWhiteSpace(req.comcod) ? "1001" : req.comcod.Trim());
            cmd.Parameters.AddWithValue("@a", req.isActive);
            cmd.Parameters.AddWithValue("@m", req.mustChangePassword);
            await cmd.ExecuteNonQueryAsync();
        }
        else
        {
            const string upd = @"
UPDATE dbo.APP_USER
SET FullName = @n, RoleName = @r, EmpId = @e, ComCod = @c, IsActive = @a, MustChangePassword = @m
WHERE UserId = @id";
            await using var cmd = new SqlCommand(upd, con);
            cmd.Parameters.AddWithValue("@id", req.userId);
            cmd.Parameters.AddWithValue("@n", req.fullName.Trim());
            cmd.Parameters.AddWithValue("@r", role);
            cmd.Parameters.AddWithValue("@e", (req.empId ?? "").Trim());
            cmd.Parameters.AddWithValue("@c", string.IsNullOrWhiteSpace(req.comcod) ? "1001" : req.comcod.Trim());
            cmd.Parameters.AddWithValue("@a", req.isActive);
            cmd.Parameters.AddWithValue("@m", req.mustChangePassword);
            await cmd.ExecuteNonQueryAsync();

            if (!string.IsNullOrWhiteSpace(req.password))
            {
                if (req.password.Length < 6)
                    throw new ArgumentException("Password must be at least 6 characters.");

                await using var pcmd = new SqlCommand("UPDATE dbo.APP_USER SET PasswordHash = @h WHERE UserId = @id", con);
                pcmd.Parameters.AddWithValue("@id", req.userId);
                pcmd.Parameters.AddWithValue("@h", PasswordHasher.Hash(req.password));
                await pcmd.ExecuteNonQueryAsync();
            }
        }
    }

    private static EAppUser MapUser(IDataRecord r)
    {
        int lastIdx = r.GetOrdinal("LastLoginAt");
        return new EAppUser
        {
            userId = r.GetInt32(r.GetOrdinal("UserId")),
            username = r.GetString(r.GetOrdinal("Username")),
            fullName = r.GetString(r.GetOrdinal("FullName")),
            roleName = r.GetString(r.GetOrdinal("RoleName")),
            empId = r.GetString(r.GetOrdinal("EmpId")),
            comcod = r.GetString(r.GetOrdinal("ComCod")),
            isActive = r.GetBoolean(r.GetOrdinal("IsActive")),
            mustChangePassword = r.GetBoolean(r.GetOrdinal("MustChangePassword")),
            lastLoginAt = r.IsDBNull(lastIdx) ? "Never" : r.GetDateTime(lastIdx).ToString("dd MMM yyyy, HH:mm")
        };
    }
}
