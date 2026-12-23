namespace Ratewall.Core.Logging;

public sealed class UnhandledExceptionGuard : IDisposable
{
    private readonly IRatewallLogger _logger;
    private readonly AppDomain _appDomain;
    private readonly bool _observeTaskExceptions;
    private bool _attached;
    private bool _disposed;

    public UnhandledExceptionGuard(
        IRatewallLogger logger,
        AppDomain? appDomain = null,
        bool observeTaskExceptions = true)
    {
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _appDomain = appDomain ?? AppDomain.CurrentDomain;
        _observeTaskExceptions = observeTaskExceptions;
    }

    public void Attach()
    {
        if (_attached || _disposed)
        {
            return;
        }

        _appDomain.UnhandledException += OnDomainUnhandledException;
        TaskScheduler.UnobservedTaskException += OnUnobservedTaskException;
        _attached = true;
        _logger.Info("ExceptionGuard", "Global AppDomain and TaskScheduler exception handlers attached.");
    }

    public void RecordUiDispatcherException(Exception exception, string source = "UI.Dispatcher")
    {
        ArgumentNullException.ThrowIfNull(exception);
        _logger.Critical(source, $"Unhandled UI dispatcher exception: {exception.Message}", exception);
        _logger.Flush();
    }

    public void RecordBackgroundException(Exception exception, string category)
    {
        ArgumentNullException.ThrowIfNull(exception);
        _logger.Critical(category, $"Unhandled background exception: {exception.Message}", exception);
        _logger.Flush();
    }

    private void OnDomainUnhandledException(object sender, UnhandledExceptionEventArgs e)
    {
        var ex = e.ExceptionObject as Exception;
        var message = ex is not null
            ? $"Fatal AppDomain exception (IsTerminating={e.IsTerminating}): {ex.Message}"
            : $"Fatal AppDomain non-Exception object (IsTerminating={e.IsTerminating}): {e.ExceptionObject}";

        _logger.Critical("AppDomain", message, ex);
        _logger.Flush();
    }

    private void OnUnobservedTaskException(object? sender, UnobservedTaskExceptionEventArgs e)
    {
        _logger.Critical("TaskScheduler", $"Unobserved background task exception: {e.Exception.Message}", e.Exception);
        _logger.Flush();

        if (_observeTaskExceptions)
        {
            e.SetObserved();
        }
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        if (_attached)
        {
            _appDomain.UnhandledException -= OnDomainUnhandledException;
            TaskScheduler.UnobservedTaskException -= OnUnobservedTaskException;
            _attached = false;
        }
    }
}
