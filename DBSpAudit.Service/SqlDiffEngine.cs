using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using DBSpAudit.Entity;

namespace DBSpAudit.Service;

public static class SqlDiffEngine
{
    private static readonly Regex WsRegex = new(@"\s+", RegexOptions.Compiled);

    public static string NormalizeHash(string sql)
    {
        if (string.IsNullOrWhiteSpace(sql)) return "";
        string norm = WsRegex.Replace(sql.Trim(), " ").ToUpperInvariant();
        byte[] bytes = SHA256.HashData(Encoding.UTF8.GetBytes(norm));
        return Convert.ToHexString(bytes);
    }

    public static string[] SplitLines(string? text)
    {
        if (string.IsNullOrEmpty(text)) return [];
        return text.Replace("\r\n", "\n").Replace('\r', '\n').Split('\n');
    }

    public static (int added, int removed, List<EDiffLine> lines) ComputeDiff(string? oldText, string? newText)
    {
        var a = SplitLines(oldText);
        var b = SplitLines(newText);
        int n = a.Length, m = b.Length;

        if (n == 0 && m == 0) return (0, 0, new List<EDiffLine>());

        if ((long)n * m > 4_000_000)
        {
            var setA = new HashSet<string>(a);
            var setB = new HashSet<string>(b);
            int remFallback = a.Count(x => !setB.Contains(x));
            int addFallback = b.Count(x => !setA.Contains(x));
            var fallbackLines = new List<EDiffLine>(n + m);
            for (int i = 0; i < n; i++)
                if (!setB.Contains(a[i]))
                    fallbackLines.Add(new EDiffLine { op = "-", oldLine = i + 1, text = a[i] });
            for (int j = 0; j < m; j++)
                fallbackLines.Add(new EDiffLine { op = setA.Contains(b[j]) ? " " : "+", newLine = j + 1, text = b[j] });
            return (addFallback, remFallback, fallbackLines);
        }

        int cols = m + 1;
        var dp = new int[(n + 1) * cols];
        for (int i = n - 1; i >= 0; i--)
        {
            int rowOff = i * cols;
            int nextOff = (i + 1) * cols;
            for (int j = m - 1; j >= 0; j--)
            {
                dp[rowOff + j] = a[i] == b[j]
                    ? dp[nextOff + j + 1] + 1
                    : Math.Max(dp[nextOff + j], dp[rowOff + j + 1]);
            }
        }

        var result = new List<EDiffLine>(Math.Max(n, m));
        int x = 0, y = 0, added = 0, removed = 0;
        while (x < n && y < m)
        {
            if (a[x] == b[y])
            {
                result.Add(new EDiffLine { op = " ", oldLine = x + 1, newLine = y + 1, text = b[y] });
                x++;
                y++;
            }
            else if (dp[(x + 1) * cols + y] >= dp[x * cols + y + 1])
            {
                result.Add(new EDiffLine { op = "-", oldLine = x + 1, text = a[x] });
                removed++;
                x++;
            }
            else
            {
                result.Add(new EDiffLine { op = "+", newLine = y + 1, text = b[y] });
                added++;
                y++;
            }
        }
        while (x < n)
        {
            result.Add(new EDiffLine { op = "-", oldLine = x + 1, text = a[x] });
            removed++;
            x++;
        }
        while (y < m)
        {
            result.Add(new EDiffLine { op = "+", newLine = y + 1, text = b[y] });
            added++;
            y++;
        }

        return (added, removed, result);
    }

    public static List<EBlameLine> ComputeLineBlame(IReadOnlyList<ESpDefinitionAudit> chronologicalVersions)
    {
        if (chronologicalVersions.Count == 0) return new List<EBlameLine>();

        var first = chronologicalVersions[0];
        var currentLines = SplitLines(first.tsqlCommand);
        var owners = currentLines.Select((t, idx) => new EBlameLine
        {
            lineNumber = idx + 1,
            text = t,
            versionNumber = first.versionNumber,
            loginName = first.loginName,
            personName = first.personName,
            hostName = first.hostName,
            eventTime = first.eventTime
        }).ToList();

        for (int vIdx = 1; vIdx < chronologicalVersions.Count; vIdx++)
        {
            var ver = chronologicalVersions[vIdx];
            var oldText = string.Join("\n", owners.Select(o => o.text));
            var (_, _, diff) = ComputeDiff(oldText, ver.tsqlCommand);

            var nextOwners = new List<EBlameLine>();
            int newLineNo = 1;
            foreach (var d in diff)
            {
                if (d.op == "-") continue;
                if (d.op == " " && d.oldLine.HasValue && d.oldLine.Value - 1 < owners.Count)
                {
                    var prev = owners[d.oldLine.Value - 1];
                    nextOwners.Add(new EBlameLine
                    {
                        lineNumber = newLineNo++,
                        text = d.text,
                        versionNumber = prev.versionNumber,
                        loginName = prev.loginName,
                        personName = prev.personName,
                        hostName = prev.hostName,
                        eventTime = prev.eventTime
                    });
                }
                else
                {
                    nextOwners.Add(new EBlameLine
                    {
                        lineNumber = newLineNo++,
                        text = d.text,
                        versionNumber = ver.versionNumber,
                        loginName = ver.loginName,
                        personName = ver.personName,
                        hostName = ver.hostName,
                        eventTime = ver.eventTime
                    });
                }
            }
            owners = nextOwners;
        }

        return owners;
    }

    public static string ClassifyIp(string? ip)
    {
        if (string.IsNullOrWhiteSpace(ip)) return "";
        string s = ip.Trim();
        if (s.Equals("local machine", StringComparison.OrdinalIgnoreCase) || s == "127.0.0.1" || s == "::1" || s == "<local machine>")
            return "Same machine";

        if (s.StartsWith("10.", StringComparison.Ordinal) ||
            s.StartsWith("192.168.", StringComparison.Ordinal) ||
            s.StartsWith("169.254.", StringComparison.Ordinal))
            return "Local network IP";

        if (s.StartsWith("172.", StringComparison.Ordinal))
        {
            var parts = s.Split('.');
            if (parts.Length >= 2 && int.TryParse(parts[1], out int second) && second >= 16 && second <= 31)
                return "Local network IP";
        }

        return "Public IP";
    }

    public static string FormatActionLabel(string? eventType)
    {
        if (string.IsNullOrWhiteSpace(eventType)) return "Change";
        if (eventType.StartsWith("CREATE", StringComparison.OrdinalIgnoreCase)) return "Create";
        if (eventType.StartsWith("ALTER", StringComparison.OrdinalIgnoreCase)) return "Alter";
        if (eventType.StartsWith("DROP", StringComparison.OrdinalIgnoreCase)) return "Drop";
        if (eventType.StartsWith("GRANT", StringComparison.OrdinalIgnoreCase)) return "Grant";
        if (eventType.StartsWith("DENY", StringComparison.OrdinalIgnoreCase)) return "Deny";
        if (eventType.StartsWith("REVOKE", StringComparison.OrdinalIgnoreCase)) return "Revoke";
        return eventType;
    }

    public static string FormatObjectTypeLabel(string? eventType)
    {
        if (string.IsNullOrWhiteSpace(eventType)) return "Database object";
        if (eventType.EndsWith("_PROCEDURE", StringComparison.OrdinalIgnoreCase)) return "Stored procedure";
        if (eventType.EndsWith("_VIEW", StringComparison.OrdinalIgnoreCase)) return "View";
        if (eventType.EndsWith("_FUNCTION", StringComparison.OrdinalIgnoreCase)) return "Function";
        if (eventType.EndsWith("_TRIGGER", StringComparison.OrdinalIgnoreCase)) return "Trigger";
        if (eventType.EndsWith("_TABLE", StringComparison.OrdinalIgnoreCase)) return "Table";
        if (eventType.EndsWith("_DATABASE", StringComparison.OrdinalIgnoreCase)) return "Permission";
        return "Database object";
    }

    public static bool IsCodeObject(string? objectTypeLabel) =>
        objectTypeLabel is "Stored procedure" or "View" or "Function" or "Trigger";

    public static bool IsSystemEvent(string? loginName, string? objectName, string? programName)
    {
        if (!string.IsNullOrWhiteSpace(loginName) &&
            (loginName.StartsWith("NT SERVICE\\", StringComparison.OrdinalIgnoreCase) ||
             loginName.StartsWith("NT AUTHORITY\\", StringComparison.OrdinalIgnoreCase)))
            return true;

        if (!string.IsNullOrWhiteSpace(objectName) &&
            (objectName.StartsWith("sp_MS", StringComparison.OrdinalIgnoreCase) ||
             objectName.StartsWith("sysdiagrams", StringComparison.OrdinalIgnoreCase)))
            return true;

        if (!string.IsNullOrWhiteSpace(programName) &&
            programName.Contains("Telemetry", StringComparison.OrdinalIgnoreCase))
            return true;

        return false;
    }
}
