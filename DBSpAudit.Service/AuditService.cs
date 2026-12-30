using System.Collections.Concurrent;
using System.Data;
using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Text.Json;
using Microsoft.AspNetCore.Http;
using Microsoft.Data.SqlClient;
using Microsoft.Extensions.DependencyInjection;
using DBSpAudit.Data;
using DBSpAudit.Data.Contracts;
using DBSpAudit.Entity;

namespace DBSpAudit.Service;

public interface IAuditService : ISpAuditLogger
{
    Task<EAuditSummary> GetSummary(string database);
    Task<EAuditDashboard> GetDashboard(EAuditFilter? filter);
    Task<EChangeLogResponse> GetChangeLog(EAuditFilter? filter);
    Task<IEnumerable<EProcedureInfo>> GetProcedures(EAuditFilter? filter);
    Task<IEnumerable<ESpAuditLog>> GetLogs(EAuditFilter? filter);
    Task<List<ESpDefinitionAudit>> GetVersions(string database, string schema, string name);
    Task<EVersionCompareResult> CompareVersions(string database, string schema, string name, int baseVersion, int targetVersion);
    Task<EInspectResponse> InspectObject(string database, string schema, string name, long auditId, int baseVersion, int targetVersion);
    Task<string> GetDefinition(string database, string schema, string name);
    Task<List<EComputerInfo>> GetComputers(string database, bool onlyUnassigned);
    Task SaveComputerMapping(EComputerMapRequest req, string updatedBy);
    Task<List<EGlobalSearchItem>> GlobalSearch(string database, string query);
}

public class AuditService(
    IDatabaseService _db,
    IHttpContextAccessor _http,
    IServiceProvider _sp) : IAuditService
{
    private static readonly CultureInfo Inv = CultureInfo.InvariantCulture;
    private const string TimeFormat = "dd MMM yyyy, HH:mm";
    private const string LogTimeFormat = "dd-MMM-yyyy HH:mm:ss";
    private const int LostCodeThreshold = 5;

    private static readonly string[] SensitiveWords = ["PASS", "PWD", "LOGIN", "TOKEN", "SECRET", "HASH"];
    private static readonly ConcurrentDictionary<string, DateTime> SkipUntil = new();

    // ------------------------------------------------------------------
    // Write SP_AUDIT_LOG (called from SP_Call.ExecuteAsync). Never throws.
    // ------------------------------------------------------------------

    public async Task LogAsync(ClassProAccessParams param, bool success, string? error, long durationMs, string connectionString)
    {
        try
        {
            if (SkipUntil.TryGetValue(connectionString, out var until) && until > DateTime.UtcNow)
                return;

            var ctx = _http.HttpContext;
            var common = _sp.GetService<ICommonService>();
            string calltype = param.Calltype ?? "";

            const string sql = @"
INSERT INTO dbo.SP_AUDIT_LOG
 (ComCod, UserId, TerminalId, ClientIp, SessionId, StoredProcedure, Calltype, Parameters, IsSuccess, ErrorMessage, DurationMs, RequestPath, HttpMethod)
VALUES
 (@ComCod, @UserId, @TerminalId, @ClientIp, @SessionId, @Sp, @Calltype, @Params, @Ok, @Err, @Ms, @Path, @Method)";

            await using var con = new SqlConnection(connectionString);
            await using var cmd = new SqlCommand(sql, con);
            cmd.Parameters.AddWithValue("@ComCod", Nz(Safe(() => common?.GetComcod())));
            cmd.Parameters.AddWithValue("@UserId", Nz(Safe(() => common?.GetUserId())));
            cmd.Parameters.AddWithValue("@TerminalId", Nz(Safe(() => common?.GetTerminalId())));
            cmd.Parameters.AddWithValue("@ClientIp", Nz(GetClientIp(ctx)));
            cmd.Parameters.AddWithValue("@SessionId", Nz(Safe(() => common?.GetSessionId())));
            cmd.Parameters.AddWithValue("@Sp", Trunc(param.StoredProcedure ?? "", 200));
            cmd.Parameters.AddWithValue("@Calltype", Nz(Trunc(calltype, 100)));
            cmd.Parameters.AddWithValue("@Params", Nz(BuildParameterJson(param, calltype)));
            cmd.Parameters.AddWithValue("@Ok", success);
            cmd.Parameters.AddWithValue("@Err", Nz(Trunc(error ?? "", 1000)));
            cmd.Parameters.AddWithValue("@Ms", (int)Math.Min(durationMs, int.MaxValue));
            cmd.Parameters.AddWithValue("@Path", Nz(Trunc(ctx?.Request.Path.Value ?? "", 300)));
            cmd.Parameters.AddWithValue("@Method", Nz(Trunc(ctx?.Request.Method ?? "", 10)));

            await con.OpenAsync();
            await cmd.ExecuteNonQueryAsync();
        }
        catch (SqlException ex) when (ex.Number == 208)
        {
            SkipUntil[connectionString] = DateTime.UtcNow.AddMinutes(1);
        }
        catch (Exception ex)
        {
            Debug.WriteLine("SP audit failed: " + ex.Message);
        }
    }

    private static string BuildParameterJson(ClassProAccessParams p, string calltype)
    {
        if (SensitiveWords.Any(w => calltype.Contains(w, StringComparison.OrdinalIgnoreCase)))
            return "{\"masked\":\"sensitive call\"}";

        var dict = new SortedDictionary<string, string>(StringComparer.Ordinal);
        foreach (var prop in p.GetType().GetProperties())
        {
            if (!(prop.Name.StartsWith("Desc") || prop.Name.StartsWith("Comp"))) continue;
            if (prop.PropertyType != typeof(string)) continue;

            var value = prop.GetValue(p) as string;
            if (string.IsNullOrEmpty(value)) continue;

            dict[prop.Name] = Trunc(value, 2000);
        }
        return JsonSerializer.Serialize(dict);
    }

    private static string GetClientIp(HttpContext? ctx)
    {
        var ip = ctx?.Connection.RemoteIpAddress;
        if (ip == null) return "";
        if (IPAddress.IsLoopback(ip)) return "127.0.0.1";
        if (ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();
        return ip.ToString();
    }

    private static string Safe(Func<string?> f) { try { return f() ?? ""; } catch { return ""; } }
    private static string Trunc(string s, int max) => s.Length <= max ? s : s[..max];
    private static object Nz(string? s) => string.IsNullOrEmpty(s) ? DBNull.Value : s;

    // ------------------------------------------------------------------
    // Read helpers & Global PC Map
    // ------------------------------------------------------------------

    private static string Text(IDataRecord r, string col)
    {
        int i = r.GetOrdinal(col);
        return r.IsDBNull(i) ? "" : Convert.ToString(r.GetValue(i), Inv) ?? "";
    }

    private static DateTime ParseDate(string? s, DateTime fallback) =>
        DateTime.TryParse(s, Inv, DateTimeStyles.None, out var d) ? d.Date : fallback.Date;

    private static string GetLocalTimeZoneLabel()
    {
        var offset = TimeZoneInfo.Local.GetUtcOffset(DateTime.Now);
        string sign = offset >= TimeSpan.Zero ? "+" : "-";
        return $"UTC{sign}{Math.Abs(offset.Hours):00}:{Math.Abs(offset.Minutes):00}";
    }

    private async Task<SqlConnection> Open(string database)
    {
        var con = new SqlConnection(await _db.GetConnectionString(database));
        await con.OpenAsync();
        return con;
    }

    private async Task<Dictionary<string, (string Person, string LocalIp, string Notes)>> LoadPcMapAsync()
    {
        var map = new Dictionary<string, (string Person, string LocalIp, string Notes)>(StringComparer.OrdinalIgnoreCase);
        try
        {
            await using var con = new SqlConnection(_db.GetCentralConnectionString());
            await con.OpenAsync();
            await using var cmd = new SqlCommand(
                "IF OBJECT_ID(N'dbo.AUDIT_PC_MAP', N'U') IS NOT NULL SELECT HostName, ISNULL(PersonName,N''), ISNULL(LocalIp,N''), ISNULL(Notes,N'') FROM dbo.AUDIT_PC_MAP",
                con);
            await using var r = await cmd.ExecuteReaderAsync();
            while (await r.ReadAsync())
                map[r.GetString(0)] = (r.GetString(1), r.GetString(2), r.GetString(3));
        }
        catch { }
        return map;
    }

    private async Task<List<string>> ResolveTargetDatabases(string? dbFilter)
    {
        if (!string.IsNullOrWhiteSpace(dbFilter) && !dbFilter.Equals("__ALL__", StringComparison.OrdinalIgnoreCase))
            return [dbFilter.Trim()];

        var dbs = await _db.GetDatabases();
        return dbs.Select(d => d.name).ToList();
    }

    private sealed record RawDefRow(
        long AuditId, DateTime EventTime, string EventType, string LoginName, string HostName,
        string ClientIp, string ProgramName, string DatabaseName, string SchemaName, string ObjectName,
        string TsqlCommand);

    private async Task<List<EChangeLogItem>> LoadEnrichedChanges(string? dbFilter, int limitPerDb = 1500)
    {
        var targets = await ResolveTargetDatabases(dbFilter);
        var pcMap = await LoadPcMapAsync();
        var allRaw = new List<RawDefRow>();

        foreach (var dbName in targets)
        {
            try
            {
                await using var con = await Open(dbName);
                await using (var chk = new SqlCommand("SELECT CASE WHEN OBJECT_ID(N'dbo.SP_DEFINITION_AUDIT', N'U') IS NOT NULL THEN 1 ELSE 0 END", con))
                {
                    if (Convert.ToInt32(await chk.ExecuteScalarAsync()) == 0)
                        continue;
                }

                const string sql = @"
SELECT TOP (@lim)
       AuditId, EventTime, ISNULL(EventType, N'') AS EventType,
       ISNULL(LoginName, N'') AS LoginName, ISNULL(HostName, N'') AS HostName,
       ISNULL(ClientIp, N'') AS ClientIp, ISNULL(ProgramName, N'') AS ProgramName,
       ISNULL(NULLIF(DatabaseName, N''), @db) AS DatabaseName,
       ISNULL(SchemaName, N'dbo') AS SchemaName, ISNULL(ObjectName, N'') AS ObjectName,
       ISNULL(TsqlCommand, N'') AS TsqlCommand
FROM dbo.SP_DEFINITION_AUDIT
ORDER BY AuditId DESC";

                await using var cmd = new SqlCommand(sql, con);
                cmd.Parameters.AddWithValue("@lim", limitPerDb);
                cmd.Parameters.AddWithValue("@db", dbName);

                await using var r = await cmd.ExecuteReaderAsync();
                while (await r.ReadAsync())
                {
                    allRaw.Add(new RawDefRow(
                        r.GetInt64(0),
                        r.GetDateTime(1),
                        r.GetString(2),
                        r.GetString(3),
                        r.GetString(4),
                        r.GetString(5),
                        r.GetString(6),
                        r.GetString(7),
                        r.GetString(8),
                        r.GetString(9),
                        r.GetString(10)
                    ));
                }
            }
            catch { }
        }

        var enriched = new List<EChangeLogItem>(allRaw.Count);
        var today = DateTime.Today;
        var yesterday = today.AddDays(-1);

        foreach (var grp in allRaw.GroupBy(x => $"{x.DatabaseName}|{x.SchemaName}|{x.ObjectName}", StringComparer.OrdinalIgnoreCase))
        {
            var ordered = grp.OrderBy(x => x.AuditId).ToList();
            string prevSql = "";
            var seenHashes = new Dictionary<string, int>(StringComparer.Ordinal);

            for (int i = 0; i < ordered.Count; i++)
            {
                var cur = ordered[i];
                int version = i + 1;

                int added = 0, removed = 0;
                if (i == 0)
                {
                    added = SqlDiffEngine.SplitLines(cur.TsqlCommand).Length;
                }
                else
                {
                    (added, removed, _) = SqlDiffEngine.ComputeDiff(prevSql, cur.TsqlCommand);
                }

                string hash = SqlDiffEngine.NormalizeHash(cur.TsqlCommand);
                int? revertedFrom = null;
                if (!string.IsNullOrEmpty(hash))
                {
                    if (seenHashes.TryGetValue(hash, out int oldVer) && oldVer < version)
                        revertedFrom = oldVer;
                    else
                        seenHashes[hash] = version;
                }

                pcMap.TryGetValue(cur.HostName, out var mappedPc);
                string ipVal = string.IsNullOrWhiteSpace(cur.ClientIp) ? "local machine" : cur.ClientIp;

                string dayLbl = cur.EventTime.Date == today ? "Today"
                              : cur.EventTime.Date == yesterday ? "Yesterday"
                              : cur.EventTime.ToString("dd MMM yyyy", Inv);

                enriched.Add(new EChangeLogItem
                {
                    auditId = cur.AuditId,
                    eventTime = cur.EventTime.ToString(TimeFormat, Inv),
                    dayLabel = dayLbl,
                    timeOnly = cur.EventTime.ToString("HH:mm:ss", Inv),
                    eventType = cur.EventType,
                    actionLabel = SqlDiffEngine.FormatActionLabel(cur.EventType),
                    objectTypeLabel = SqlDiffEngine.FormatObjectTypeLabel(cur.EventType),
                    databaseName = cur.DatabaseName,
                    schemaName = cur.SchemaName,
                    objectName = cur.ObjectName,
                    versionNumber = version,
                    linesAdded = added,
                    linesRemoved = removed,
                    isLostCode = removed >= LostCodeThreshold,
                    revertedFromVersion = revertedFrom,
                    isSystemEvent = SqlDiffEngine.IsSystemEvent(cur.LoginName, cur.ObjectName, cur.ProgramName),
                    loginName = cur.LoginName,
                    personName = mappedPc.Person ?? "",
                    hostName = cur.HostName,
                    clientIp = ipVal,
                    ipCategory = SqlDiffEngine.ClassifyIp(ipVal),
                    programName = cur.ProgramName,
                    tsqlCommand = cur.TsqlCommand
                });

                prevSql = cur.TsqlCommand;
            }
        }

        return enriched
            .OrderByDescending(x => DateTime.ParseExact(x.eventTime, TimeFormat, Inv))
            .ThenByDescending(x => x.auditId)
            .ToList();
    }

    private static List<EChangeLogItem> ApplyChangeFilters(List<EChangeLogItem> items, EAuditFilter f)
    {
        var from = ParseDate(f.fromDate ?? "", DateTime.Today.AddDays(-30));
        var to = ParseDate(f.toDate ?? "", DateTime.Today).AddDays(1);

        IEnumerable<EChangeLogItem> q = items.Where(x =>
        {
            var dt = DateTime.ParseExact(x.eventTime, TimeFormat, Inv);
            return dt >= from && dt < to;
        });

        if (!string.IsNullOrWhiteSpace(f.user))
            q = q.Where(x => x.loginName.Equals(f.user.Trim(), StringComparison.OrdinalIgnoreCase)
                          || x.personName.Equals(f.user.Trim(), StringComparison.OrdinalIgnoreCase));

        if (!string.IsNullOrWhiteSpace(f.pc))
            q = q.Where(x => x.hostName.Equals(f.pc.Trim(), StringComparison.OrdinalIgnoreCase));

        if (!string.IsNullOrWhiteSpace(f.eventAction))
            q = q.Where(x => x.actionLabel.Equals(f.eventAction.Trim(), StringComparison.OrdinalIgnoreCase));

        if (!string.IsNullOrWhiteSpace(f.storedProcedure))
        {
            string kw = f.storedProcedure.Trim();
            q = q.Where(x =>
                x.objectName.Contains(kw, StringComparison.OrdinalIgnoreCase) ||
                x.schemaName.Contains(kw, StringComparison.OrdinalIgnoreCase) ||
                x.loginName.Contains(kw, StringComparison.OrdinalIgnoreCase) ||
                x.personName.Contains(kw, StringComparison.OrdinalIgnoreCase) ||
                x.hostName.Contains(kw, StringComparison.OrdinalIgnoreCase) ||
                x.clientIp.Contains(kw, StringComparison.OrdinalIgnoreCase) ||
                x.tsqlCommand.Contains(kw, StringComparison.OrdinalIgnoreCase));
        }

        return q.ToList();
    }

    // ------------------------------------------------------------------
    // Summary / Dashboard / Change Log
    // ------------------------------------------------------------------

    public async Task<EAuditSummary> GetSummary(string database)
    {
        var status = await _db.GetStatus(database);
        var s = new EAuditSummary();

        await using var con = await Open(database);
        await using (var cmd = new SqlCommand(@"
SELECT (SELECT COUNT(*) FROM sys.procedures WHERE is_ms_shipped = 0),
       (SELECT COUNT(*) FROM sys.procedures WHERE is_ms_shipped = 0 AND modify_date >= DATEADD(DAY, -7, GETDATE()))", con))
        await using (var r = await cmd.ExecuteReaderAsync())
        {
            if (await r.ReadAsync())
            {
                s.totalProcedures = r.GetInt32(0);
                s.changedLast7Days = r.GetInt32(1);
            }
        }

        if (status.tablesInstalled)
        {
            await using var cmd = new SqlCommand(@"
SELECT (SELECT COUNT(*) FROM dbo.SP_DEFINITION_AUDIT WHERE EventTime >= DATEADD(HOUR, -24, SYSDATETIME())),
       (SELECT COUNT(*) FROM dbo.SP_AUDIT_LOG        WHERE EventTime >= DATEADD(HOUR, -24, SYSDATETIME())),
       (SELECT COUNT(*) FROM dbo.SP_AUDIT_LOG        WHERE EventTime >= DATEADD(HOUR, -24, SYSDATETIME()) AND IsSuccess = 0),
       (SELECT COUNT(DISTINCT UserId) FROM dbo.SP_AUDIT_LOG WHERE EventTime >= DATEADD(HOUR, -24, SYSDATETIME()))", con);
            await using var r = await cmd.ExecuteReaderAsync();
            if (await r.ReadAsync())
            {
                s.procEdits24h = r.GetInt32(0);
                s.dataCalls24h = r.GetInt32(1);
                s.failed24h = r.GetInt32(2);
                s.users24h = r.GetInt32(3);
            }
        }

        return s;
    }

    private static List<EChangeLogItem> ApplyShowFilter(List<EChangeLogItem> items, string? show)
    {
        if (string.Equals(show, "code", StringComparison.OrdinalIgnoreCase))
            return items.Where(x => SqlDiffEngine.IsCodeObject(x.objectTypeLabel)).ToList();
        if (string.Equals(show, "lost", StringComparison.OrdinalIgnoreCase))
            return items.Where(x => x.isLostCode).ToList();
        if (string.Equals(show, "reverted", StringComparison.OrdinalIgnoreCase))
            return items.Where(x => x.revertedFromVersion.HasValue).ToList();
        return items;
    }

    public async Task<EAuditDashboard> GetDashboard(EAuditFilter? filter)
    {
        var f = filter ?? new EAuditFilter();
        string activeDb = string.IsNullOrWhiteSpace(f.database) || string.Equals(f.database, "__ALL__", StringComparison.OrdinalIgnoreCase)
            ? _db.GetDefaultDatabaseName()
            : f.database;

        var status = await _db.GetStatus(activeDb);
        var allDbs = (await _db.GetDatabases()).ToList();
        var allItems = await LoadEnrichedChanges(f.database);
        var periodFiltered = ApplyChangeFilters(allItems, f);

        var visible = f.includeSystem ? periodFiltered : periodFiltered.Where(x => !x.isSystemEvent).ToList();
        int hiddenSys = periodFiltered.Count(x => x.isSystemEvent);
        visible = ApplyShowFilter(visible, f.show);

        var lostItems = visible.Where(x => x.isLostCode).ToList();

        return new EAuditDashboard
        {
            database = activeDb,
            tablesInstalled = status.tablesInstalled,
            triggerExists = status.triggerExists,
            triggerEnabled = status.triggerEnabled,
            canInstall = status.canInstall,
            collectorRunning = status.collectorRunning,
            collectorLastChecked = status.collectorLastChecked,
            timeZoneLabel = GetLocalTimeZoneLabel(),
            totalChanges = visible.Count,
            lostCodeCount = lostItems.Count,
            uniqueLogins = visible.Select(x => x.loginName).Where(x => x != "").Distinct(StringComparer.OrdinalIgnoreCase).Count(),
            uniquePcs = visible.Select(x => x.hostName).Where(x => x != "").Distinct(StringComparer.OrdinalIgnoreCase).Count(),
            databasesChanged = visible.Select(x => x.databaseName).Where(x => x != "").Distinct(StringComparer.OrdinalIgnoreCase).Count(),
            databasesRegistered = allDbs.Count,
            hiddenSystemCount = hiddenSys,
            lostCodeChanges = lostItems.Take(25).Select(StripSql).ToList(),
            availableLogins = allItems.Select(x => x.loginName).Where(x => x != "").Distinct(StringComparer.OrdinalIgnoreCase).OrderBy(x => x).ToList(),
            availablePcs = allItems.Select(x => x.hostName).Where(x => x != "").Distinct(StringComparer.OrdinalIgnoreCase).OrderBy(x => x).ToList()
        };
    }

    public async Task<EChangeLogResponse> GetChangeLog(EAuditFilter? filter)
    {
        var f = filter ?? new EAuditFilter();
        var (colRun, colTime) = await _db.GetCollectorStatusAsync();
        var allItems = await LoadEnrichedChanges(f.database);
        var periodFiltered = ApplyChangeFilters(allItems, f);

        int hiddenSys = periodFiltered.Count(x => x.isSystemEvent);
        var visible = f.includeSystem ? periodFiltered : periodFiltered.Where(x => !x.isSystemEvent).ToList();

        int totalCount = visible.Count;
        int codeCount = visible.Count(x => SqlDiffEngine.IsCodeObject(x.objectTypeLabel));
        int lostCount = visible.Count(x => x.isLostCode);
        int revCount = visible.Count(x => x.revertedFromVersion.HasValue);

        visible = ApplyShowFilter(visible, f.show);

        return new EChangeLogResponse
        {
            totalCount = totalCount,
            codeCount = codeCount,
            lostCodeCount = lostCount,
            revertedCount = revCount,
            hiddenSystemCount = hiddenSys,
            collectorRunning = colRun,
            collectorLastChecked = colTime,
            timeZoneLabel = GetLocalTimeZoneLabel(),
            items = visible.Take(400).Select(StripSql).ToList(),
            availableLogins = allItems.Select(x => x.loginName).Where(x => x != "").Distinct(StringComparer.OrdinalIgnoreCase).OrderBy(x => x).ToList(),
            availablePcs = allItems.Select(x => x.hostName).Where(x => x != "").Distinct(StringComparer.OrdinalIgnoreCase).OrderBy(x => x).ToList()
        };
    }

    private static EChangeLogItem StripSql(EChangeLogItem x) => new()
    {
        auditId = x.auditId,
        eventTime = x.eventTime,
        dayLabel = x.dayLabel,
        timeOnly = x.timeOnly,
        eventType = x.eventType,
        actionLabel = x.actionLabel,
        objectTypeLabel = x.objectTypeLabel,
        databaseName = x.databaseName,
        schemaName = x.schemaName,
        objectName = x.objectName,
        versionNumber = x.versionNumber,
        linesAdded = x.linesAdded,
        linesRemoved = x.linesRemoved,
        isLostCode = x.isLostCode,
        revertedFromVersion = x.revertedFromVersion,
        isSystemEvent = x.isSystemEvent,
        loginName = x.loginName,
        personName = x.personName,
        hostName = x.hostName,
        clientIp = x.clientIp,
        ipCategory = x.ipCategory,
        programName = x.programName,
        tsqlCommand = ""
    };

    // ------------------------------------------------------------------
    // Procedures & SP Data Calls
    // ------------------------------------------------------------------

    public async Task<IEnumerable<EProcedureInfo>> GetProcedures(EAuditFilter? filter)
    {
        var f = filter ?? new EAuditFilter();
        string db = string.IsNullOrWhiteSpace(f.database) || string.Equals(f.database, "__ALL__", StringComparison.OrdinalIgnoreCase)
            ? _db.GetDefaultDatabaseName()
            : f.database;

        var status = await _db.GetStatus(db);
        var pcMap = await LoadPcMapAsync();
        var list = new List<EProcedureInfo>();

        string apply = status.tablesInstalled
            ? @"OUTER APPLY (SELECT TOP 1 d.EventTime, d.EventType, d.LoginName, d.HostName, d.ClientIp
                             FROM dbo.SP_DEFINITION_AUDIT d
                             WHERE d.ObjectName = o.name AND d.SchemaName = s.name
                             ORDER BY d.AuditId DESC) a
                OUTER APPLY (SELECT COUNT(*) AS VersionCount
                             FROM dbo.SP_DEFINITION_AUDIT d2
                             WHERE d2.ObjectName = o.name AND d2.SchemaName = s.name) vc"
            : @"OUTER APPLY (SELECT CAST(NULL AS datetime2) AS EventTime, CAST(NULL AS nvarchar(100)) AS EventType,
                                   CAST(NULL AS nvarchar(256)) AS LoginName, CAST(NULL AS nvarchar(128)) AS HostName,
                                   CAST(NULL AS nvarchar(50)) AS ClientIp) a
                OUTER APPLY (SELECT 0 AS VersionCount) vc";

        string sql = $@"
SELECT TOP (2000) s.name AS SchemaName, o.name AS ProcName,
       CASE o.type WHEN 'P' THEN 'Stored procedure' WHEN 'V' THEN 'View' WHEN 'TR' THEN 'Trigger' ELSE 'Function' END AS ObjectType,
       o.create_date, o.modify_date,
       a.EventTime, a.EventType, a.LoginName, a.HostName, a.ClientIp, vc.VersionCount
FROM sys.objects o
JOIN sys.schemas s ON s.schema_id = o.schema_id
{apply}
WHERE o.is_ms_shipped = 0
  AND o.type IN ('P', 'V', 'FN', 'IF', 'TF', 'TR')
  AND (@name = '' OR o.name LIKE '%' + @name + '%')
  AND (@days = 0 OR o.modify_date >= DATEADD(DAY, -@days, GETDATE()))
ORDER BY o.modify_date DESC";

        await using var con = await Open(db);
        await using var cmd = new SqlCommand(sql, con);
        cmd.Parameters.AddWithValue("@name", (f.storedProcedure ?? "").Trim());
        cmd.Parameters.AddWithValue("@days", Math.Max(0, f.days));

        await using var r = await cmd.ExecuteReaderAsync();
        while (await r.ReadAsync())
        {
            string host = Text(r, "HostName");
            pcMap.TryGetValue(host, out var mapped);

            list.Add(new EProcedureInfo
            {
                schemaName = Text(r, "SchemaName"),
                procName = Text(r, "ProcName"),
                objectType = Text(r, "ObjectType"),
                createDate = r.GetDateTime(r.GetOrdinal("create_date")).ToString(TimeFormat, Inv),
                modifyDate = r.GetDateTime(r.GetOrdinal("modify_date")).ToString(TimeFormat, Inv),
                lastAuditTime = r.IsDBNull(r.GetOrdinal("EventTime")) ? "" : r.GetDateTime(r.GetOrdinal("EventTime")).ToString(TimeFormat, Inv),
                lastEventType = Text(r, "EventType"),
                lastLogin = Text(r, "LoginName"),
                lastPerson = mapped.Person ?? "",
                lastHost = host,
                lastIp = Text(r, "ClientIp"),
                versionCount = r.IsDBNull(r.GetOrdinal("VersionCount")) ? 0 : r.GetInt32(r.GetOrdinal("VersionCount"))
            });
        }
        return list;
    }

    public async Task<IEnumerable<ESpAuditLog>> GetLogs(EAuditFilter? filter)
    {
        var f = filter ?? new EAuditFilter();
        string db = string.IsNullOrWhiteSpace(f.database) || string.Equals(f.database, "__ALL__", StringComparison.OrdinalIgnoreCase)
            ? _db.GetDefaultDatabaseName()
            : f.database;

        var list = new List<ESpAuditLog>();
        if (!(await _db.GetStatus(db)).tablesInstalled) return list;

        const string sql = @"
SELECT TOP (1000) AuditId, EventTime, ComCod, UserId, TerminalId, ClientIp, SessionId, StoredProcedure,
       Calltype, Parameters, IsSuccess, ErrorMessage, DurationMs, RequestPath
FROM dbo.SP_AUDIT_LOG
WHERE EventTime >= @from AND EventTime < DATEADD(DAY, 1, @to)
  AND (@user = '' OR UserId LIKE '%' + @user + '%')
  AND (@ip = '' OR ClientIp LIKE '%' + @ip + '%')
  AND (@sp = '' OR StoredProcedure LIKE '%' + @sp + '%' OR Calltype LIKE '%' + @sp + '%')
  AND (@status = '' OR IsSuccess = CASE WHEN @status = '1' THEN 1 ELSE 0 END)
ORDER BY AuditId DESC";

        await using var con = await Open(db);
        await using var cmd = new SqlCommand(sql, con);
        cmd.Parameters.AddWithValue("@from", ParseDate(f.fromDate, DateTime.Today.AddDays(-7)));
        cmd.Parameters.AddWithValue("@to", ParseDate(f.toDate, DateTime.Today));
        cmd.Parameters.AddWithValue("@user", (f.user ?? "").Trim());
        cmd.Parameters.AddWithValue("@ip", (f.ip ?? "").Trim());
        cmd.Parameters.AddWithValue("@sp", (f.storedProcedure ?? "").Trim());
        cmd.Parameters.AddWithValue("@status", f.status ?? "");

        await using var r = await cmd.ExecuteReaderAsync();
        while (await r.ReadAsync())
        {
            list.Add(new ESpAuditLog
            {
                auditId = Convert.ToInt64(r["AuditId"]),
                eventTime = r.GetDateTime(r.GetOrdinal("EventTime")).ToString(LogTimeFormat, Inv),
                comcod = Text(r, "ComCod"),
                userId = Text(r, "UserId"),
                terminalId = Text(r, "TerminalId"),
                clientIp = Text(r, "ClientIp"),
                sessionId = Text(r, "SessionId"),
                storedProcedure = Text(r, "StoredProcedure"),
                calltype = Text(r, "Calltype"),
                parameters = Text(r, "Parameters"),
                isSuccess = Convert.ToBoolean(r["IsSuccess"]),
                errorMessage = Text(r, "ErrorMessage"),
                durationMs = r.IsDBNull(r.GetOrdinal("DurationMs")) ? 0 : Convert.ToInt32(r["DurationMs"]),
                requestPath = Text(r, "RequestPath")
            });
        }
        return list;
    }

    // ------------------------------------------------------------------
    // GitHub-Style Versions, Diff Compare, Line Blame & Object Inspect
    // ------------------------------------------------------------------

    public async Task<List<ESpDefinitionAudit>> GetVersions(string database, string schema, string name)
    {
        string db = string.IsNullOrWhiteSpace(database) || database == "__ALL__"
            ? _db.GetDefaultDatabaseName()
            : database;

        var list = new List<ESpDefinitionAudit>();
        if (!(await _db.GetStatus(db)).tablesInstalled) return list;

        var pcMap = await LoadPcMapAsync();

        const string sql = @"
SELECT AuditId, EventTime, ISNULL(EventType,N'') AS EventType,
       ISNULL(LoginName,N'') AS LoginName, ISNULL(HostName,N'') AS HostName,
       ISNULL(ClientIp,N'') AS ClientIp, ISNULL(ProgramName,N'') AS ProgramName,
       ISNULL(DatabaseName,N'') AS DatabaseName, ISNULL(SchemaName,N'') AS SchemaName,
       ISNULL(ObjectName,N'') AS ObjectName, ISNULL(TsqlCommand,N'') AS TsqlCommand
FROM dbo.SP_DEFINITION_AUDIT
WHERE SchemaName = @s AND ObjectName = @n
ORDER BY AuditId ASC";

        await using var con = await Open(db);
        await using var cmd = new SqlCommand(sql, con);
        cmd.Parameters.AddWithValue("@s", schema ?? "dbo");
        cmd.Parameters.AddWithValue("@n", name ?? "");

        await using var r = await cmd.ExecuteReaderAsync();
        string prevSql = "";
        var seenHashes = new Dictionary<string, int>(StringComparer.Ordinal);
        int ver = 0;

        while (await r.ReadAsync())
        {
            ver++;
            string sqlText = r.GetString(r.GetOrdinal("TsqlCommand"));
            string evType = r.GetString(r.GetOrdinal("EventType"));
            string host = r.GetString(r.GetOrdinal("HostName"));
            string ip = r.GetString(r.GetOrdinal("ClientIp"));
            string ipVal = string.IsNullOrWhiteSpace(ip) ? "local machine" : ip;

            pcMap.TryGetValue(host, out var mapped);

            int added = 0, removed = 0;
            if (ver == 1)
                added = SqlDiffEngine.SplitLines(sqlText).Length;
            else
                (added, removed, _) = SqlDiffEngine.ComputeDiff(prevSql, sqlText);

            string hash = SqlDiffEngine.NormalizeHash(sqlText);
            int? revertedFrom = null;
            if (!string.IsNullOrEmpty(hash))
            {
                if (seenHashes.TryGetValue(hash, out int oldVer) && oldVer < ver)
                    revertedFrom = oldVer;
                else
                    seenHashes[hash] = ver;
            }

            list.Add(new ESpDefinitionAudit
            {
                auditId = r.GetInt64(r.GetOrdinal("AuditId")),
                versionNumber = ver,
                eventTime = r.GetDateTime(r.GetOrdinal("EventTime")).ToString(TimeFormat, Inv),
                eventType = evType,
                actionLabel = SqlDiffEngine.FormatActionLabel(evType),
                objectTypeLabel = SqlDiffEngine.FormatObjectTypeLabel(evType),
                loginName = r.GetString(r.GetOrdinal("LoginName")),
                personName = mapped.Person ?? "",
                hostName = host,
                clientIp = ipVal,
                ipCategory = SqlDiffEngine.ClassifyIp(ipVal),
                programName = r.GetString(r.GetOrdinal("ProgramName")),
                databaseName = string.IsNullOrWhiteSpace(r.GetString(r.GetOrdinal("DatabaseName"))) ? db : r.GetString(r.GetOrdinal("DatabaseName")),
                schemaName = r.GetString(r.GetOrdinal("SchemaName")),
                objectName = r.GetString(r.GetOrdinal("ObjectName")),
                tsqlCommand = sqlText,
                linesAdded = added,
                linesRemoved = removed,
                isLostCode = removed >= LostCodeThreshold,
                revertedFromVersion = revertedFrom
            });

            prevSql = sqlText;
        }

        list.Reverse(); // newest first
        return list;
    }

    public async Task<EVersionCompareResult> CompareVersions(string database, string schema, string name, int baseVersion, int targetVersion)
    {
        var newestFirst = await GetVersions(database, schema, name);
        var chronological = newestFirst.OrderBy(v => v.versionNumber).ToList();

        if (chronological.Count == 0)
            return new EVersionCompareResult { databaseName = database, schemaName = schema, objectName = name };

        var target = chronological.FirstOrDefault(v => v.versionNumber == targetVersion) ?? chronological[^1];
        var baseVerObj = baseVersion > 0 ? chronological.FirstOrDefault(v => v.versionNumber == baseVersion) : null;

        string oldSql = baseVerObj?.tsqlCommand ?? "";
        var (added, removed, diffLines) = SqlDiffEngine.ComputeDiff(oldSql, target.tsqlCommand);
        var blameScope = chronological.Where(v => v.versionNumber <= target.versionNumber).ToList();
        var blameLines = SqlDiffEngine.ComputeLineBlame(blameScope);

        return new EVersionCompareResult
        {
            databaseName = database,
            schemaName = schema,
            objectName = name,
            baseVersion = baseVerObj?.versionNumber ?? 0,
            targetVersion = target.versionNumber,
            added = added,
            removed = removed,
            diffLines = diffLines,
            blameLines = blameLines,
            targetMeta = target
        };
    }

    public async Task<EInspectResponse> InspectObject(string database, string schema, string name, long auditId, int baseVersion, int targetVersion)
    {
        string db = string.IsNullOrWhiteSpace(database) || database == "__ALL__"
            ? _db.GetDefaultDatabaseName()
            : database;
        var n = name ?? "";
        var sc = string.IsNullOrWhiteSpace(schema) ? "dbo" : schema;
        var versions = await GetVersions(db, sc, n);
        string liveDef = await GetDefinition(db, sc, n);

        EVersionCompareResult? cmp = null;
        if (versions.Count > 0)
        {
            int targetVer = targetVersion;
            if (targetVer <= 0 && auditId > 0)
                targetVer = versions.FirstOrDefault(v => v.auditId == auditId)?.versionNumber ?? versions[0].versionNumber;
            if (targetVer <= 0)
                targetVer = versions[0].versionNumber;

            int baseVer = baseVersion >= 0 ? baseVersion : (targetVer > 1 ? targetVer - 1 : 0);
            if (baseVersion == 0 && targetVer > 1 && auditId == 0 && targetVersion == 0)
                baseVer = targetVer - 1;

            cmp = await CompareVersions(db, sc, n, baseVer, targetVer);
        }

        return new EInspectResponse
        {
            databaseName = db,
            schemaName = sc,
            objectName = n,
            liveDefinition = liveDef,
            versions = versions,
            compare = cmp
        };
    }

    public async Task<string> GetDefinition(string database, string schema, string name)
    {
        string db = string.IsNullOrWhiteSpace(database) || database == "__ALL__"
            ? _db.GetDefaultDatabaseName()
            : database;

        await using var con = await Open(db);
        await using var cmd = new SqlCommand("SELECT OBJECT_DEFINITION(OBJECT_ID(QUOTENAME(@s) + N'.' + QUOTENAME(@n)))", con);
        cmd.Parameters.AddWithValue("@s", schema ?? "dbo");
        cmd.Parameters.AddWithValue("@n", name ?? "");
        var v = await cmd.ExecuteScalarAsync();
        return v == null || v == DBNull.Value ? "" : Convert.ToString(v) ?? "";
    }

    // ------------------------------------------------------------------
    // PCs / Computers (Global across audited databases)
    // ------------------------------------------------------------------

    public async Task<List<EComputerInfo>> GetComputers(string database, bool onlyUnassigned)
    {
        var allItems = await LoadEnrichedChanges(database, 3000);
        var mapDict = await LoadPcMapAsync();

        var result = allItems
            .Where(x => !string.IsNullOrWhiteSpace(x.hostName))
            .GroupBy(x => x.hostName, StringComparer.OrdinalIgnoreCase)
            .Select(g =>
            {
                mapDict.TryGetValue(g.Key, out var mapped);
                var addrs = g.Select(x => x.clientIp)
                    .Where(ip => !string.IsNullOrWhiteSpace(ip))
                    .Distinct(StringComparer.OrdinalIgnoreCase)
                    .Select(ip => new EComputerAddress { ip = ip, category = SqlDiffEngine.ClassifyIp(ip) })
                    .ToList();

                var logins = string.Join(", ", g.Select(x => x.loginName).Where(l => !string.IsNullOrWhiteSpace(l)).Distinct(StringComparer.OrdinalIgnoreCase));
                var last = g.First();

                return new EComputerInfo
                {
                    hostName = g.Key,
                    recordedCount = g.Count(),
                    addresses = addrs,
                    logins = logins,
                    lastChange = last.eventTime,
                    personName = mapped.Person ?? "",
                    localIp = mapped.LocalIp ?? "",
                    notes = mapped.Notes ?? ""
                };
            })
            .OrderByDescending(c => DateTime.TryParseExact(c.lastChange, TimeFormat, Inv, DateTimeStyles.None, out var d) ? d : DateTime.MinValue)
            .ToList();

        if (onlyUnassigned)
            result = result.Where(c => string.IsNullOrWhiteSpace(c.personName)).ToList();

        return result;
    }

    public async Task SaveComputerMapping(EComputerMapRequest req, string updatedBy)
    {
        if (string.IsNullOrWhiteSpace(req.hostName))
            throw new ArgumentException("PC HostName is required.");

        await using var con = new SqlConnection(_db.GetCentralConnectionString());
        await con.OpenAsync();
        const string sql = @"
MERGE dbo.AUDIT_PC_MAP AS t
USING (SELECT @host AS HostName) AS s ON t.HostName = s.HostName
WHEN MATCHED THEN
    UPDATE SET PersonName = @person, LocalIp = @ip, Notes = @notes, UpdatedBy = @by, UpdatedAt = SYSDATETIME()
WHEN NOT MATCHED THEN
    INSERT (HostName, PersonName, LocalIp, Notes, UpdatedBy, UpdatedAt)
    VALUES (@host, @person, @ip, @notes, @by, SYSDATETIME());";

        await using var cmd = new SqlCommand(sql, con);
        cmd.Parameters.AddWithValue("@host", req.hostName.Trim());
        cmd.Parameters.AddWithValue("@person", (req.personName ?? "").Trim());
        cmd.Parameters.AddWithValue("@ip", (req.localIp ?? "").Trim());
        cmd.Parameters.AddWithValue("@notes", (req.notes ?? "").Trim());
        cmd.Parameters.AddWithValue("@by", updatedBy);
        await cmd.ExecuteNonQueryAsync();
    }

    // ------------------------------------------------------------------
    // Global Ctrl+K Command Search
    // ------------------------------------------------------------------

    public async Task<List<EGlobalSearchItem>> GlobalSearch(string database, string query)
    {
        var results = new List<EGlobalSearchItem>();
        string q = (query ?? "").Trim();

        var pages = new (string Title, string Sub, string Url, string Cat)[]
        {
            ("Dashboard", "Who changed what on SQL Server and lost-code alerts", "/Audit/Dashboard", "Page"),
            ("Change log", "Every recorded SQL change with diffs, blame & history", "/Audit/Changes", "Page"),
            ("PCs", "Computers that made changes, IP addresses & owners", "/Audit/Computers", "Page"),
            ("Procedures", "Stored procedures, views, functions & DDL trigger setup", "/Audit/Procedures", "Page"),
            ("SP data calls", "Stored procedure executions audited via SP_Call", "/Audit/Calls", "Page"),
            ("Demo entry", "Test SP_Call Save, Delete & Fail audit entries", "/Demo/Index", "Page"),
            ("Users & roles", "Manage logins, Admin/Viewer roles & passwords", "/Admin/Users", "Page"),
            ("User guide", "How to read diffs, blame, lost code & PCs", "/Help/Viewer", "Page")
        };

        foreach (var p in pages)
        {
            if (string.IsNullOrEmpty(q) ||
                p.Title.Contains(q, StringComparison.OrdinalIgnoreCase) ||
                p.Sub.Contains(q, StringComparison.OrdinalIgnoreCase))
            {
                results.Add(new EGlobalSearchItem { category = p.Cat, title = p.Title, subtitle = p.Sub, url = p.Url, badge = "Go" });
            }
        }

        if (q.Length < 2) return results.Take(10).ToList();

        string db = string.IsNullOrWhiteSpace(database) || database == "__ALL__"
            ? _db.GetDefaultDatabaseName()
            : database;

        try
        {
            await using var con = await Open(db);
            await using var cmd = new SqlCommand(@"
SELECT TOP (8) s.name, o.name,
       CASE o.type WHEN 'P' THEN 'Stored procedure' WHEN 'V' THEN 'View' WHEN 'TR' THEN 'Trigger' ELSE 'Function' END AS Kind
FROM sys.objects o
JOIN sys.schemas s ON s.schema_id = o.schema_id
WHERE o.is_ms_shipped = 0 AND o.type IN ('P','V','FN','IF','TF','TR') AND o.name LIKE '%' + @q + '%'", con);
            cmd.Parameters.AddWithValue("@q", q);
            await using var r = await cmd.ExecuteReaderAsync();
            while (await r.ReadAsync())
            {
                string sc = r.GetString(0), nm = r.GetString(1), kind = r.GetString(2);
                results.Add(new EGlobalSearchItem
                {
                    category = "SQL Object",
                    title = $"{sc}.{nm}",
                    subtitle = $"{kind} in {db}",
                    url = $"/Audit/Inspect?db={Uri.EscapeDataString(db)}&schema={Uri.EscapeDataString(sc)}&name={Uri.EscapeDataString(nm)}",
                    badge = "Blame / Diff"
                });
            }
        }
        catch { }

        return results.Take(16).ToList();
    }
}
