using System.Data;
using System.Diagnostics;
using System.Text.RegularExpressions;
using Microsoft.Data.SqlClient;
using Microsoft.Extensions.Configuration;
using DBSpAudit.Data.Contracts;

namespace DBSpAudit.Data.Implementations;

public class SP_Call(IConfiguration config, ISpAuditLogger audit) : ISP_Call
{
    private Exception? _error;

    public Exception? GetError() => _error;

    private string ConnectionString(string? conn) =>
        conn ?? config.GetConnectionString("DefaultConnection")
        ?? throw new InvalidOperationException("Connection string 'DefaultConnection' not found");

    // Calltype -> @CallType, Comp1 -> @Comp1, Desc01 -> @Desc1 ...
    private static SqlCommand Build(ClassProAccessParams p, SqlConnection con)
    {
        if (string.IsNullOrWhiteSpace(p.StoredProcedure))
            throw new ArgumentException("StoredProcedure is required");

        var cmd = new SqlCommand(p.StoredProcedure, con)
        {
            CommandType = CommandType.StoredProcedure,
            CommandTimeout = 120
        };

        foreach (var prop in typeof(ClassProAccessParams).GetProperties())
        {
            if (prop.PropertyType != typeof(string) || prop.Name == nameof(ClassProAccessParams.StoredProcedure))
                continue;

            var value = prop.GetValue(p) as string;
            if (value == null) continue;

            string name;
            if (prop.Name == nameof(ClassProAccessParams.Calltype)) name = "@CallType";
            else if (prop.Name == nameof(ClassProAccessParams.Comp1)) name = "@Comp1";
            else
            {
                var m = Regex.Match(prop.Name, @"^Desc(\d+)$");
                if (!m.Success) continue;
                name = "@Desc" + int.Parse(m.Groups[1].Value);
            }

            cmd.Parameters.AddWithValue(name, value);
        }

        return cmd;
    }

    public async Task<DataSet> DataSetAsync(ClassProAccessParams parm, string? conn = null)
    {
        _error = null;
        try
        {
            await using var con = new SqlConnection(ConnectionString(conn));
            await using var cmd = Build(parm, con);
            using var adapter = new SqlDataAdapter(cmd);

            var ds = new DataSet();
            await Task.Run(() => adapter.Fill(ds));
            return ds;
        }
        catch (Exception ex)
        {
            _error = ex;
            throw;
        }
    }

    // Data changing call: automatically audited into dbo.SP_AUDIT_LOG
    public async Task<bool> ExecuteAsync(ClassProAccessParams parm, string? conn = null)
    {
        string cs = ConnectionString(conn);
        var sw = Stopwatch.StartNew();
        bool ok = false;
        string? err = null;

        try
        {
            ok = await ExecuteCoreAsync(parm, cs);
            return ok;
        }
        catch (Exception ex)
        {
            err = ex.Message;
            throw;
        }
        finally
        {
            sw.Stop();
            await audit.LogAsync(parm, ok, err, sw.ElapsedMilliseconds, cs);
        }
    }

    private async Task<bool> ExecuteCoreAsync(ClassProAccessParams parm, string cs)
    {
        _error = null;
        try
        {
            await using var con = new SqlConnection(cs);
            await using var cmd = Build(parm, con);

            await con.OpenAsync();
            await cmd.ExecuteNonQueryAsync();
            return true;
        }
        catch (Exception ex)
        {
            _error = ex;
            throw;
        }
    }
}
