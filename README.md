# DBSpAudit (.NET 11)

ASP.NET Core MVC (.NET 11) SQL Server Change Auditing & GitHub-Style Code History Solution.

## Features
- **Dashboard**: Total recorded changes, **Lost code** alert card (changes removing 5+ lines), unique logins & PCs, changed vs registered databases, live background **Collector** status, and recent lost-code feed.
- **Change log**: Filter by Database, Login, PC, Period, Show (`All changes`, `Code`, `Lost code`, `Old code came back`), Action (`Create`, `Alter`, `Drop`, `Grant`), Search, and `Show hidden system events`. Day-grouped timeline with `+added / -removed` diff blocks and revert detection (`Same as old version N`).
- **GitHub-Style Code Inspector (`/Audit/Inspect`)**:
  - **Unified & Split (Side-by-Side) Diff** between any two saved versions with `Changes only` toggle.
  - **Line-by-Line Blame**: Attributes every line in the SQL definition to the version, login/person, workstation, and timestamp that wrote it.
  - **Version History**: Full chronological version timeline + Copy SQL / Download `.sql`.
- **PCs (`/Audit/Computers`)**: Tracks every workstation, automatically classifies client IP addresses (`Public IP`, `Local network IP`, `Same machine`), lists logins & counts, and lets Admins map `Person` & `Local IP`.
- **Procedures (`/Audit/Procedures`)**: Lists all procedures, views, functions, and triggers via `sys.objects`, with one-click audit installation (`Install audit in this database`) and DDL trigger pause/resume.
- **SP Data Calls (`/Audit/Calls`) & Demo Entry (`/Demo/Index`)**: Audits every data-changing stored procedure call made through `SP_Call.ExecuteAsync` (user, company code, terminal, IP, session, masked/JSON parameters, success/failed, duration ms).
- **Auth & Roles**: Split-screen Sign-In, PBKDF2-SHA256 hashed credentials, `Admin` (full access) & `Viewer` (strict read-only) roles, Change Password, `Ctrl+K` Command Palette, Light/Dark theme toggle, and printable **User Guide**.

## Projects
| Project | Purpose |
|---|---|
| `DBSpAudit.Entity` | Models, DTOs, filters, diff/blame entities |
| `DBSpAudit.Data` | `ClassProAccessParams`, `ISP_Call` / `SP_Call` (`ExecuteAsync` audit hook), `IUnitOfWork`, `ISpAuditLogger` |
| `DBSpAudit.Service` | `AuditService`, `DatabaseService`, `AuthService`, `CollectorBackgroundService`, `SqlDiffEngine`, `DemoService`, embedded SQL scripts |
| `DBSpAudit.Web` | ASP.NET Core MVC web portal |
| `Database/` | `00_CentralStore.sql`, `01_AuditObjects.sql`, `02_DemoObjects.sql` |

## Run
1. Open `DBSpAudit.sln` in Visual Studio (supporting .NET 11) or run `dotnet run --project DBSpAudit.Web` with the .NET 11 SDK.
2. Check `DBSpAudit.Web/appsettings.json`:
   - `ConnectionStrings:Server`: SQL Server instance (`Server=.;Database=master;Trusted_Connection=True;TrustServerCertificate=True;`).
   - `ConnectionStrings:DefaultConnection`: Central portal database (`DBSpAudit`), auto-created and seeded on first startup when `Database:AutoInitializeDefaultDatabase` is `true`.
3. Sign in with a default seeded user:
   - `admin` / `Admin@123` (`Admin`)
   - `viewer` / `Viewer@123` (`Viewer`, read-only)
4. Use **Procedures** -> **Install audit in this database** to enable DDL + SP audit tracking on any other ERP database on the SQL Server instance.

## Integrating into an ERP
- Copy `DBSpAudit.Data` (`ISpAuditLogger`, `SP_Call`) and `AuditService`, and register them in `Program.cs`.
- `SP_Call.ExecuteAsync` writes each audit row to `dbo.SP_AUDIT_LOG` in the same database the call used.
- Calltypes containing `PASS`, `PWD`, `LOGIN`, `TOKEN`, `SECRET`, or `HASH` automatically store masked parameters.
