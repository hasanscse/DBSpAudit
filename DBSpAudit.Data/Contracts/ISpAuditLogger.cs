namespace DBSpAudit.Data.Contracts;

/// <summary>
/// Implemented by AuditService (DBSpAudit.Service). Declared here so SP_Call can log
/// without DBSpAudit.Data referencing DBSpAudit.Service.
/// </summary>
public interface ISpAuditLogger
{
    /// <param name="connectionString">connection used for the call: the audit row is written to the same database</param>
    Task LogAsync(ClassProAccessParams param, bool success, string? error, long durationMs, string connectionString);
}
