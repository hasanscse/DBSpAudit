using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace DBSpAudit.Service;

public class CollectorBackgroundService(
    IServiceProvider _sp,
    ILogger<CollectorBackgroundService> _logger) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        await Task.Delay(TimeSpan.FromSeconds(5), stoppingToken);

        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                using var scope = _sp.CreateScope();
                var db = scope.ServiceProvider.GetRequiredService<IDatabaseService>();
                await db.PulseCollectorAsync();
            }
            catch (Exception ex)
            {
                _logger.LogDebug(ex, "Collector cycle skipped.");
            }

            try
            {
                await Task.Delay(TimeSpan.FromSeconds(45), stoppingToken);
            }
            catch (OperationCanceledException)
            {
                break;
            }
        }
    }
}
