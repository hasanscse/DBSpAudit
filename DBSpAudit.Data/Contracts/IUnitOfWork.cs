namespace DBSpAudit.Data.Contracts;

public interface IUnitOfWork
{
    ISP_Call SP_Call { get; }
}
