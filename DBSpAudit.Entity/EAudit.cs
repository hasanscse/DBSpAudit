namespace DBSpAudit.Entity;

public class EDatabase
{
    public string name { get; set; } = "";
}

public class EAuditStatus
{
    public string database { get; set; } = "";
    public bool tablesInstalled { get; set; }
    public bool triggerExists { get; set; }
    public bool triggerEnabled { get; set; }
    public bool demoInstalled { get; set; }
    public bool canInstall { get; set; }
    public bool collectorRunning { get; set; }
    public string collectorLastChecked { get; set; } = "";
}

public class EAuditSummary
{
    public int totalProcedures { get; set; }
    public int changedLast7Days { get; set; }
    public int procEdits24h { get; set; }
    public int dataCalls24h { get; set; }
    public int failed24h { get; set; }
    public int users24h { get; set; }
}

public class EAuditDashboard
{
    public string database { get; set; } = "";
    public bool tablesInstalled { get; set; }
    public bool triggerExists { get; set; }
    public bool triggerEnabled { get; set; }
    public bool canInstall { get; set; }
    public bool collectorRunning { get; set; }
    public string collectorLastChecked { get; set; } = "";
    public string timeZoneLabel { get; set; } = "";
    public int totalChanges { get; set; }
    public int lostCodeCount { get; set; }
    public int uniqueLogins { get; set; }
    public int uniquePcs { get; set; }
    public int databasesChanged { get; set; }
    public int databasesRegistered { get; set; }
    public int hiddenSystemCount { get; set; }
    public List<EChangeLogItem> lostCodeChanges { get; set; } = new();
    public List<string> availableLogins { get; set; } = new();
    public List<string> availablePcs { get; set; } = new();
}

public class EChangeLogItem
{
    public long auditId { get; set; }
    public string eventTime { get; set; } = "";
    public string dayLabel { get; set; } = "";
    public string timeOnly { get; set; } = "";
    public string eventType { get; set; } = "";
    public string actionLabel { get; set; } = "";
    public string objectTypeLabel { get; set; } = "";
    public string databaseName { get; set; } = "";
    public string schemaName { get; set; } = "";
    public string objectName { get; set; } = "";
    public int versionNumber { get; set; }
    public int linesAdded { get; set; }
    public int linesRemoved { get; set; }
    public bool isLostCode { get; set; }
    public int? revertedFromVersion { get; set; }
    public bool isSystemEvent { get; set; }
    public string loginName { get; set; } = "";
    public string personName { get; set; } = "";
    public string hostName { get; set; } = "";
    public string clientIp { get; set; } = "";
    public string ipCategory { get; set; } = "";
    public string programName { get; set; } = "";
    public string tsqlCommand { get; set; } = "";
}

public class EChangeLogResponse
{
    public int totalCount { get; set; }
    public int codeCount { get; set; }
    public int lostCodeCount { get; set; }
    public int revertedCount { get; set; }
    public int hiddenSystemCount { get; set; }
    public bool collectorRunning { get; set; }
    public string collectorLastChecked { get; set; } = "";
    public string timeZoneLabel { get; set; } = "";
    public List<EChangeLogItem> items { get; set; } = new();
    public List<string> availableLogins { get; set; } = new();
    public List<string> availablePcs { get; set; } = new();
}

public class EProcedureInfo
{
    public string schemaName { get; set; } = "";
    public string procName { get; set; } = "";
    public string objectType { get; set; } = "";
    public string createDate { get; set; } = "";
    public string modifyDate { get; set; } = "";
    public string lastEventType { get; set; } = "";
    public string lastAuditTime { get; set; } = "";
    public string lastLogin { get; set; } = "";
    public string lastPerson { get; set; } = "";
    public string lastHost { get; set; } = "";
    public string lastIp { get; set; } = "";
    public int versionCount { get; set; }
}

public class ESpAuditLog
{
    public long auditId { get; set; }
    public string eventTime { get; set; } = "";
    public string comcod { get; set; } = "";
    public string userId { get; set; } = "";
    public string terminalId { get; set; } = "";
    public string clientIp { get; set; } = "";
    public string sessionId { get; set; } = "";
    public string storedProcedure { get; set; } = "";
    public string calltype { get; set; } = "";
    public string parameters { get; set; } = "";
    public bool isSuccess { get; set; }
    public string errorMessage { get; set; } = "";
    public int durationMs { get; set; }
    public string requestPath { get; set; } = "";
}

public class ESpDefinitionAudit
{
    public long auditId { get; set; }
    public int versionNumber { get; set; }
    public string eventTime { get; set; } = "";
    public string eventType { get; set; } = "";
    public string actionLabel { get; set; } = "";
    public string objectTypeLabel { get; set; } = "";
    public string loginName { get; set; } = "";
    public string personName { get; set; } = "";
    public string hostName { get; set; } = "";
    public string clientIp { get; set; } = "";
    public string ipCategory { get; set; } = "";
    public string programName { get; set; } = "";
    public string databaseName { get; set; } = "";
    public string schemaName { get; set; } = "";
    public string objectName { get; set; } = "";
    public string tsqlCommand { get; set; } = "";
    public int linesAdded { get; set; }
    public int linesRemoved { get; set; }
    public bool isLostCode { get; set; }
    public int? revertedFromVersion { get; set; }
}

public class EComputerAddress
{
    public string ip { get; set; } = "";
    public string category { get; set; } = "";
}

public class EComputerInfo
{
    public string hostName { get; set; } = "";
    public int recordedCount { get; set; }
    public List<EComputerAddress> addresses { get; set; } = new();
    public string logins { get; set; } = "";
    public string lastChange { get; set; } = "";
    public string personName { get; set; } = "";
    public string localIp { get; set; } = "";
    public string notes { get; set; } = "";
}

public class EComputerMapRequest
{
    public string hostName { get; set; } = "";
    public string personName { get; set; } = "";
    public string localIp { get; set; } = "";
    public string notes { get; set; } = "";
}

public class EBlameLine
{
    public int lineNumber { get; set; }
    public string text { get; set; } = "";
    public int versionNumber { get; set; }
    public string loginName { get; set; } = "";
    public string personName { get; set; } = "";
    public string hostName { get; set; } = "";
    public string eventTime { get; set; } = "";
}

public class EDiffLine
{
    public string op { get; set; } = " ";
    public int? oldLine { get; set; }
    public int? newLine { get; set; }
    public string text { get; set; } = "";
}

public class EVersionCompareResult
{
    public string databaseName { get; set; } = "";
    public string schemaName { get; set; } = "";
    public string objectName { get; set; } = "";
    public int baseVersion { get; set; }
    public int targetVersion { get; set; }
    public int added { get; set; }
    public int removed { get; set; }
    public List<EDiffLine> diffLines { get; set; } = new();
    public List<EBlameLine> blameLines { get; set; } = new();
    public ESpDefinitionAudit? targetMeta { get; set; }
}

public class EInspectResponse
{
    public string databaseName { get; set; } = "";
    public string schemaName { get; set; } = "";
    public string objectName { get; set; } = "";
    public string liveDefinition { get; set; } = "";
    public List<ESpDefinitionAudit> versions { get; set; } = new();
    public EVersionCompareResult? compare { get; set; }
}

public class EAuditFilter
{
    public string? database { get; set; } = "";
    public string? fromDate { get; set; } = "";
    public string? toDate { get; set; } = "";
    public string? user { get; set; } = "";
    public string? pc { get; set; } = "";
    public string? ip { get; set; } = "";
    public string? storedProcedure { get; set; } = "";
    public string? show { get; set; } = "";        // "", "code", "lost", "reverted"
    public string? eventAction { get; set; } = ""; // "", "Create", "Alter", "Drop"
    public string? status { get; set; } = "";      // "", "1", "0"
    public bool includeSystem { get; set; }
    public int days { get; set; }
}

public class EGlobalSearchItem
{
    public string category { get; set; } = "";
    public string title { get; set; } = "";
    public string subtitle { get; set; } = "";
    public string url { get; set; } = "";
    public string badge { get; set; } = "";
}

public class ENote
{
    public int id { get; set; }
    public string empId { get; set; } = "";
    public string note { get; set; } = "";
    public string createdBy { get; set; } = "";
    public string createdAt { get; set; } = "";
}

public class EAppUser
{
    public int userId { get; set; }
    public string username { get; set; } = "";
    public string fullName { get; set; } = "";
    public string roleName { get; set; } = "Viewer";
    public string empId { get; set; } = "";
    public string comcod { get; set; } = "1001";
    public bool isActive { get; set; } = true;
    public bool mustChangePassword { get; set; }
    public string lastLoginAt { get; set; } = "";
}

public class ESaveUserRequest
{
    public int userId { get; set; }
    public string username { get; set; } = "";
    public string fullName { get; set; } = "";
    public string roleName { get; set; } = "Viewer";
    public string empId { get; set; } = "";
    public string comcod { get; set; } = "1001";
    public bool isActive { get; set; } = true;
    public bool mustChangePassword { get; set; }
    public string password { get; set; } = "";
}
