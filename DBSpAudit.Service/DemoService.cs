using System.Data;
using System.Globalization;
using DBSpAudit.Data;
using DBSpAudit.Data.Contracts;
using DBSpAudit.Entity;

namespace DBSpAudit.Service;

public interface IDemoService
{
    Exception? GetError();
    Task<IEnumerable<ENote>> GetNotes(string database);
    Task<bool> SaveNote(string database, string note);
    Task<bool> DeleteNote(string database, string id);
    Task<bool> FailTest(string database);
}

// Sample ERP-style SP_Call consumer: every Save / Delete / FailTest invokes SP_Call.ExecuteAsync
// on the selected database and produces a real row in dbo.SP_AUDIT_LOG.
public class DemoService(ICommonService _commonService, IUnitOfWork _unitOfWork, IDatabaseService _db) : IDemoService
{
    private const string Sp = "dbo.SP_DEMO_ENTRY";

    public Exception? GetError() => _unitOfWork.SP_Call.GetError();

    public async Task<IEnumerable<ENote>> GetNotes(string database)
    {
        string cs = await _db.GetConnectionString(database);

        var ds = await _unitOfWork.SP_Call.DataSetAsync(new ClassProAccessParams
        {
            StoredProcedure = Sp,
            Calltype = "GET_NOTES",
            Comp1 = _commonService.GetComcod()
        }, cs);

        var list = new List<ENote>();
        foreach (DataRow r in ds.Tables[0].Rows)
        {
            list.Add(new ENote
            {
                id = Convert.ToInt32(r["Id"]),
                empId = Convert.ToString(r["EmpId"]) ?? "",
                note = Convert.ToString(r["Note"]) ?? "",
                createdBy = Convert.ToString(r["CreatedBy"]) ?? "",
                createdAt = Convert.ToString(r["CreatedAt"], CultureInfo.InvariantCulture) ?? ""
            });
        }
        return list;
    }

    public async Task<bool> SaveNote(string database, string note) =>
        await _unitOfWork.SP_Call.ExecuteAsync(new ClassProAccessParams
        {
            StoredProcedure = Sp,
            Calltype = "INSERT_NOTE",
            Comp1 = _commonService.GetComcod(),
            Desc01 = _commonService.GetEmpId(),
            Desc02 = note,
            Desc03 = _commonService.GetUserId()
        }, await _db.GetConnectionString(database));

    public async Task<bool> DeleteNote(string database, string id) =>
        await _unitOfWork.SP_Call.ExecuteAsync(new ClassProAccessParams
        {
            StoredProcedure = Sp,
            Calltype = "DELETE_NOTE",
            Comp1 = _commonService.GetComcod(),
            Desc01 = id
        }, await _db.GetConnectionString(database));

    public async Task<bool> FailTest(string database) =>
        await _unitOfWork.SP_Call.ExecuteAsync(new ClassProAccessParams
        {
            StoredProcedure = Sp,
            Calltype = "FAIL_TEST",
            Comp1 = _commonService.GetComcod()
        }, await _db.GetConnectionString(database));
}
