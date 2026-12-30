using System.Reflection;
using System.Text.RegularExpressions;
using Microsoft.Data.SqlClient;
using Microsoft.Extensions.Configuration;
using DBSpAudit.Entity;

namespace DBSpAudit.Service;

public interface IDatabaseService
{
    Task<IEnumerable<EDatabase>> GetDatabases();
    Task<string> GetConnectionString(string? database);
    Task<EAuditStatus> GetStatus(string? database);
    Task InstallAudit(string database);
    Task InstallDemo(string database);
    Task SetTrigger(string database, bool enable);
    Task EnsureCentralStoreReadyAsync();
    Task PulseCollectorAsync();
    Task<(bool Running, string LastChecked)> GetCollectorStatusAsync();
    string GetCentralConnectionString();
    string GetDefaultDatabaseName();
}

public class DatabaseService(IConfiguration _config, IAuthService _auth) : IDatabaseService
{
    private static readonly Regex SafeDbName = new(@"^[A-Za-z0-9_]{2,64}$", RegexOptions.Compiled);

    private string ServerConnectionString =>
        _config.GetConnectionString("Server")
        ?? throw new InvalidOperationException("Connection string 'Server' not found.");

    private string DefaultConnectionString =>
        _config.GetConnectionString("DefaultConnection")
        ?? throw new InvalidOperationException("Connection string 'DefaultConnection' not found.");

    public string GetCentralConnectionString() => DefaultConnectionString;

    public string GetDefaultDatabaseName()
    {
        var b = new SqlConnectionStringBuilder(DefaultConnectionString);
        return string.IsNullOrWhiteSpace(b.InitialCatalog) ? "DBSpAudit" : b.InitialCatalog;
    }

    public async Task<IEnumerable<EDatabase>> GetDatabases()
    {
        bool showSystem = _config.GetValue<bool>("Audit:ShowSystemDatabases");
        var list = new List<EDatabase>();

        string sql = @"SELECT name FROM sys.databases
                       WHERE state = 0 AND HAS_DBACCESS(name) = 1"
                     + (showSystem ? "" : " AND database_id > 4")
                     + " ORDER BY name";

        await using var con = new SqlConnection(ServerConnectionString);
        await using var cmd = new SqlCommand(sql, con);
        await con.OpenAsync();
        await using var r = await cmd.ExecuteReaderAsync();
        while (await r.ReadAsync())
            list.Add(new EDatabase { name = r.GetString(0) });

        return list;
    }

    public async Task<string> GetConnectionString(string? database)
    {
        string db = string.IsNullOrWhiteSpace(database) ? GetDefaultDatabaseName() : database.Trim();

        await using (var con = new SqlConnection(ServerConnectionString))
        await using (var cmd = new SqlCommand("SELECT COUNT(*) FROM sys.databases WHERE name = @n AND state = 0 AND HAS_DBACCESS(name) = 1", con))
        {
            cmd.Parameters.AddWithValue("@n", db);
            await con.OpenAsync();
            if (Convert.ToInt32(await cmd.ExecuteScalarAsync()) == 0)
                throw new ArgumentException("Database not found or no access: " + db);
        }

        var b = new SqlConnectionStringBuilder(ServerConnectionString) { InitialCatalog = db };
        return b.ConnectionString;
    }

    public async Task<EAuditStatus> GetStatus(string? database)
    {
        string db = string.IsNullOrWhiteSpace(database) ? GetDefaultDatabaseName() : database.Trim();
        string cs = await GetConnectionString(db);

        const string sql = @"
SELECT
 CAST(CASE WHEN OBJECT_ID(N'dbo.SP_AUDIT_LOG', N'U') IS NOT NULL AND OBJECT_ID(N'dbo.SP_DEFINITION_AUDIT', N'U') IS NOT NULL THEN 1 ELSE 0 END AS bit),
 CAST(CASE WHEN EXISTS (SELECT 1 FROM sys.triggers WHERE parent_class = 0 AND name = N'trg_AuditStoredProcedureChange') THEN 1 ELSE 0 END AS bit),
 CAST(CASE WHEN EXISTS (SELECT 1 FROM sys.triggers WHERE parent_class = 0 AND name = N'trg_AuditStoredProcedureChange' AND is_disabled = 0) THEN 1 ELSE 0 END AS bit),
 CAST(CASE WHEN OBJECT_ID(N'dbo.SP_DEMO_ENTRY', N'P') IS NOT NULL THEN 1 ELSE 0 END AS bit),
 CAST(CASE WHEN IS_SRVROLEMEMBER('sysadmin') = 1 OR IS_MEMBER('db_owner') = 1 THEN 1 ELSE 0 END AS bit)";

        await using var con = new SqlConnection(cs);
        await using var cmd = new SqlCommand(sql, con);
        await con.OpenAsync();
        await using var r = await cmd.ExecuteReaderAsync();
        await r.ReadAsync();

        var (colRun, colTime) = await GetCollectorStatusAsync();

        return new EAuditStatus
        {
            database = db,
            tablesInstalled = r.GetBoolean(0),
            triggerExists = r.GetBoolean(1),
            triggerEnabled = r.GetBoolean(2),
            demoInstalled = r.GetBoolean(3),
            canInstall = r.GetBoolean(4),
            collectorRunning = colRun,
            collectorLastChecked = colTime
        };
    }

    public async Task InstallAudit(string database)
    {
        string cs = await GetConnectionString(database);
        await RunScript(cs, LoadScript("01_AuditObjects.sql"));
        await CaptureInitialBaselineOrSync(cs, database);
    }

    public async Task InstallDemo(string database)
    {
        string cs = await GetConnectionString(database);
        await RunScript(cs, LoadScript("02_DemoObjects.sql"));
    }

    public async Task SetTrigger(string database, bool enable)
    {
        string cs = await GetConnectionString(database);
        string sql = (enable ? "ENABLE" : "DISABLE") + " TRIGGER trg_AuditStoredProcedureChange ON DATABASE";

        await using var con = new SqlConnection(cs);
        await con.OpenAsync();
        await using var cmd = new SqlCommand(sql, con);
        await cmd.ExecuteNonQueryAsync();
    }

    public async Task EnsureCentralStoreReadyAsync()
    {
        string centralDb = GetDefaultDatabaseName();
        if (!SafeDbName.IsMatch(centralDb)) return;

        await using (var con = new SqlConnection(ServerConnectionString))
        {
            await con.OpenAsync();
            await using var cmd = new SqlCommand($@"
IF DB_ID(@n) IS NULL
BEGIN
    CREATE DATABASE [{centralDb}];
END", con);
            cmd.Parameters.AddWithValue("@n", centralDb);
            await cmd.ExecuteNonQueryAsync();
        }

        await RunScript(DefaultConnectionString, LoadScript("00_CentralStore.sql"));
        await _auth.EnsureDefaultUsersAsync(DefaultConnectionString);
        await InstallAudit(centralDb);
        await PulseCollectorAsync();
    }

    public async Task<(bool Running, string LastChecked)> GetCollectorStatusAsync()
    {
        try
        {
            await using var con = new SqlConnection(DefaultConnectionString);
            await con.OpenAsync();
            await using var cmd = new SqlCommand(
                "IF OBJECT_ID(N'dbo.AUDIT_COLLECTOR_STATE', N'U') IS NOT NULL SELECT TOP 1 LastCheckedAt, StatusText FROM dbo.AUDIT_COLLECTOR_STATE",
                con);
            await using var r = await cmd.ExecuteReaderAsync();
            if (await r.ReadAsync())
            {
                var dt = r.GetDateTime(0);
                bool run = (r.GetString(1) ?? "").Equals("Running", StringComparison.OrdinalIgnoreCase);
                return (run, FormatRelativeTime(dt));
            }
        }
        catch { }
        return (true, "just now");
    }

    public async Task PulseCollectorAsync()
    {
        int snapshotCount = 0;
        try
        {
            var dbs = await GetDatabases();
            foreach (var db in dbs)
            {
                try
                {
                    var b = new SqlConnectionStringBuilder(ServerConnectionString) { InitialCatalog = db.name };
                    snapshotCount += await SyncChangedModulesIfMissing(b.ConnectionString, db.name);
                }
                catch { }
            }

            await using var con = new SqlConnection(DefaultConnectionString);
            await con.OpenAsync();
            await using var cmd = new SqlCommand(@"
IF OBJECT_ID(N'dbo.AUDIT_COLLECTOR_STATE', N'U') IS NOT NULL
BEGIN
    IF NOT EXISTS (SELECT 1 FROM dbo.AUDIT_COLLECTOR_STATE WHERE Id = 1)
        INSERT INTO dbo.AUDIT_COLLECTOR_STATE (Id, LastCheckedAt, LastSnapshotCount, StatusText) VALUES (1, SYSDATETIME(), @cnt, N'Running');
    ELSE
        UPDATE dbo.AUDIT_COLLECTOR_STATE SET LastCheckedAt = SYSDATETIME(), LastSnapshotCount = @cnt, StatusText = N'Running' WHERE Id = 1;
END", con);
            cmd.Parameters.AddWithValue("@cnt", snapshotCount);
            await cmd.ExecuteNonQueryAsync();
        }
        catch { }
    }

    private static async Task CaptureInitialBaselineOrSync(string cs, string dbName)
    {
        await using var con = new SqlConnection(cs);
        await con.OpenAsync();

        await using var chk = new SqlCommand("IF OBJECT_ID(N'dbo.SP_DEFINITION_AUDIT', N'U') IS NULL SELECT -1 ELSE SELECT COUNT(*) FROM dbo.SP_DEFINITION_AUDIT", con);
        int count = Convert.ToInt32(await chk.ExecuteScalarAsync());
        if (count != 0) return;

        const string seedSql = @"
INSERT INTO dbo.SP_DEFINITION_AUDIT
    (EventTime, EventType, LoginName, HostName, ClientIp, ProgramName, DatabaseName, SchemaName, ObjectName, TsqlCommand)
SELECT
    o.modify_date,
    CASE o.type
        WHEN 'P'  THEN N'CREATE_PROCEDURE'
        WHEN 'V'  THEN N'CREATE_VIEW'
        WHEN 'TR' THEN N'CREATE_TRIGGER'
        ELSE N'CREATE_FUNCTION'
    END,
    ORIGINAL_LOGIN(),
    HOST_NAME(),
    N'127.0.0.1',
    N'Baseline Collector',
    @db,
    s.name,
    o.name,
    m.definition
FROM sys.objects o
JOIN sys.schemas s ON s.schema_id = o.schema_id
JOIN sys.sql_modules m ON m.object_id = o.object_id
WHERE o.is_ms_shipped = 0
  AND o.type IN ('P', 'V', 'FN', 'IF', 'TF', 'TR')
  AND m.definition IS NOT NULL;";

        await using var ins = new SqlCommand(seedSql, con);
        ins.Parameters.AddWithValue("@db", dbName);
        await ins.ExecuteNonQueryAsync();
    }

    private static async Task<int> SyncChangedModulesIfMissing(string cs, string dbName)
    {
        await using var con = new SqlConnection(cs);
        await con.OpenAsync();

        // Only sync databases where audit tables are installed
        await using var chk = new SqlCommand("SELECT CASE WHEN OBJECT_ID(N'dbo.SP_DEFINITION_AUDIT', N'U') IS NOT NULL THEN 1 ELSE 0 END", con);
        if (Convert.ToInt32(await chk.ExecuteScalarAsync()) == 0)
            return 0;

        const string findSql = @"
SELECT s.name AS SchemaName, o.name AS ObjectName, o.type, o.modify_date, m.definition,
       lastAudit.TsqlCommand AS LastSql
FROM sys.objects o
JOIN sys.schemas s ON s.schema_id = o.schema_id
JOIN sys.sql_modules m ON m.object_id = o.object_id
OUTER APPLY (
    SELECT TOP 1 d.TsqlCommand
    FROM dbo.SP_DEFINITION_AUDIT d
    WHERE d.SchemaName = s.name AND d.ObjectName = o.name
    ORDER BY d.AuditId DESC
) lastAudit
WHERE o.is_ms_shipped = 0
  AND o.type IN ('P', 'V', 'FN', 'IF', 'TF', 'TR')
  AND m.definition IS NOT NULL
  AND (lastAudit.TsqlCommand IS NULL OR lastAudit.TsqlCommand <> m.definition);";

        var missing = new List<(string Schema, string Name, string Type, DateTime ModDate, string Def, bool IsNew)>();
        await using (var cmd = new SqlCommand(findSql, con))
        await using (var r = await cmd.ExecuteReaderAsync())
        {
            while (await r.ReadAsync())
            {
                missing.Add((
                    r.GetString(0),
                    r.GetString(1),
                    r.GetString(2).Trim(),
                    r.GetDateTime(3),
                    r.GetString(4),
                    r.IsDBNull(5)
                ));
            }
        }

        if (missing.Count == 0) return 0;

        const string insSql = @"
INSERT INTO dbo.SP_DEFINITION_AUDIT
    (EventTime, EventType, LoginName, HostName, ClientIp, ProgramName, DatabaseName, SchemaName, ObjectName, TsqlCommand)
VALUES
    (@dt, @et, ORIGINAL_LOGIN(), HOST_NAME(), N'127.0.0.1', N'Collector Sync', @db, @sc, @ob, @sql);";

        foreach (var m in missing)
        {
            string prefix = m.IsNew ? "CREATE_" : "ALTER_";
            string suffix = m.Type switch
            {
                "P" => "PROCEDURE",
                "V" => "VIEW",
                "TR" => "TRIGGER",
                _ => "FUNCTION"
            };
            await using var ins = new SqlCommand(insSql, con);
            ins.Parameters.AddWithValue("@dt", m.ModDate);
            ins.Parameters.AddWithValue("@et", prefix + suffix);
            ins.Parameters.AddWithValue("@db", dbName);
            ins.Parameters.AddWithValue("@sc", m.Schema);
            ins.Parameters.AddWithValue("@ob", m.Name);
            ins.Parameters.AddWithValue("@sql", m.Def);
            await ins.ExecuteNonQueryAsync();
        }

        return missing.Count;
    }

    private static string LoadScript(string fileName)
    {
        var asm = Assembly.GetExecutingAssembly();
        string resource = asm.GetManifestResourceNames()
            .Single(n => n.EndsWith("." + fileName, StringComparison.OrdinalIgnoreCase));

        using var stream = asm.GetManifestResourceStream(resource)!;
        using var reader = new StreamReader(stream);
        return reader.ReadToEnd();
    }

    private static async Task RunScript(string cs, string script)
    {
        var batches = Regex.Split(script, @"^\s*GO\s*$", RegexOptions.Multiline | RegexOptions.IgnoreCase)
            .Select(b => b.Trim())
            .Where(b => b.Length > 0);

        await using var con = new SqlConnection(cs);
        await con.OpenAsync();

        foreach (var batch in batches)
        {
            await using var cmd = new SqlCommand(batch, con) { CommandTimeout = 120 };
            await cmd.ExecuteNonQueryAsync();
        }
    }

    public static string FormatRelativeTime(DateTime localTime)
    {
        var span = DateTime.Now - localTime;
        if (span.TotalSeconds < 65) return "just now";
        if (span.TotalMinutes < 60) return $"{(int)span.TotalMinutes}m ago";
        if (span.TotalHours < 24) return $"{(int)span.TotalHours}h ago";
        return localTime.ToString("dd MMM, HH:mm");
    }
}
