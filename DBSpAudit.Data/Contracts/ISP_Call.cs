using System.Data;

namespace DBSpAudit.Data.Contracts;

public interface ISP_Call
{
    Task<DataSet> DataSetAsync(ClassProAccessParams parm, string? conn = null);
    Task<bool> ExecuteAsync(ClassProAccessParams parm, string? conn = null);
    Exception? GetError();
}
