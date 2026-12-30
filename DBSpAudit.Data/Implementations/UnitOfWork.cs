using DBSpAudit.Data.Contracts;

namespace DBSpAudit.Data.Implementations;

public class UnitOfWork(ISP_Call spCall) : IUnitOfWork
{
    public ISP_Call SP_Call => spCall;
}
