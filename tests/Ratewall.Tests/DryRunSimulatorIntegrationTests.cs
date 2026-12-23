using Ratewall.Core.Engine;
using Ratewall.Core.Logging;
using Ratewall.Core.Simulation;
using Ratewall.Core.Storage;
using Ratewall.Core.Storage.Models;

namespace Ratewall.Tests;

public sealed class DryRunSimulatorIntegrationTests : IDisposable
{
    private readonly string _tempDir;

    public DryRunSimulatorIntegrationTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), $"Ratewall_DryRun_{Guid.NewGuid():N}");
        Directory.CreateDirectory(_tempDir);
    }

    [Fact]
    public void FullDryRunPipelineExecutesSafelyAndPersistsMetrics()
    {
        var logPath = Path.Combine(_tempDir, "dryrun.log");
        var dbPath = Path.Combine(_tempDir, "dryrun.db");
        var clock = new ManualTimeProvider();

        using var logger = new RotatingFileLogger(logPath, timeProvider: clock);
        using var store = new SqliteTrafficStore(dbPath, logger);

        var simulator = new DryRunTrafficSimulator();
        var report = simulator.RunAllScenarios(store, logger, clock);

        Assert.Equal(EngineOperatingMode.DryRun, report.Mode);
        Assert.Equal("DRY-RUN", report.ModeBadge);
        Assert.True(report.Scenarios.Count >= 20);
        Assert.All(report.Scenarios, s => Assert.True(s.PassedExpectation, $"Scenario failed: {s.ScenarioName} ({s.Notes})"));
        Assert.True(report.ExemptCount >= 6);
        Assert.True(report.DelayedCount + report.DroppedCongestionCount > 0);
        Assert.True(report.PanicRestoredCleanly);
        Assert.NotEmpty(report.StoredTopApps);
        Assert.Contains(report.QuotaStatuses, q => q.Level >= QuotaAlertLevel.WarningReached);
        Assert.Contains("DRY-RUN", RotatingFileLoggerTests.ReadAllTextShared(logPath));
    }

    public void Dispose()
    {
        if (Directory.Exists(_tempDir))
        {
            Directory.Delete(_tempDir, recursive: true);
        }
    }
}
