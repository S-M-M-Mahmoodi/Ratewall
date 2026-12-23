using System.Reflection;
using System.Runtime.CompilerServices;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Markup;
using System.Windows.Threading;
using Ratewall.App.Models;
using Ratewall.App.ViewModels;
using Ratewall.Core.Shaping;
using Ratewall.Core.Storage.Models;
using Ratewall.Platform.Windows.Monitoring;

namespace Ratewall.Tests;

public sealed class Phase3UiAndLifecycleTests
{
    [Fact]
    public void TokenBucket_DebtFloorPreventsMultiSecondStallAfterJumboBurstAndRateDrop()
    {
        var clock = new ManualTimeProvider();
        // Low 20 KB/s limit -> default max debt 0.5s = -10,240 bytes floor!
        var bucket = new TokenBucket(20 * 1024, clock, maxDebtSeconds: 0.5);
        Assert.Equal(-10_240, bucket.MinTokensFloor);

        // Jumbo 65,535-byte packet arrives -> passes without deadlock and debt is clamped to floor!
        Assert.True(bucket.TryAcquire(65_535, out var wait));
        Assert.Equal(TimeSpan.Zero, wait);
        Assert.Equal(-10_240, bucket.AvailableTokens);

        // Next 1,500-byte packet waits ~0.57s (NOT 3+ seconds!)
        Assert.False(bucket.TryAcquire(1500, out var nextWait));
        Assert.True(nextWait < TimeSpan.FromSeconds(1.0), $"Expected < 1.0s wait, got {nextWait.TotalSeconds:0.00}s");

        // Dynamic rate drop from 5 MB/s to 20 KB/s also clamps existing debt immediately.
        var clock2 = new ManualTimeProvider();
        var bucket2 = new TokenBucket(SpeedLimitPresets.Mb5, clock2, maxDebtSeconds: 0.5);
        Assert.True(bucket2.TryAcquire(65_535, out _));
        bucket2.UpdateRate(20 * 1024);
        Assert.True(bucket2.AvailableTokens >= -10_240);
    }

    [Fact]
    public void WindowsNetworkMonitorService_DisposeUnsubscribesPowerEventsAndBlocksFurtherSnapshots()
    {
        var weakRef = CreateAndDisposeService();

        for (var i = 0; i < 4; i++)
        {
            GC.Collect();
            GC.WaitForPendingFinalizers();
        }

        // If SystemEvents.PowerModeChanged remained subscribed, the static event would pin the instance alive.
        Assert.False(weakRef.IsAlive, "WindowsNetworkMonitorService remained rooted after Dispose (SystemEvents leak).");
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static WeakReference CreateAndDisposeService()
    {
        var svc = new WindowsNetworkMonitorService(new WindowsNetworkMonitorOptions
        {
            ExtractProcessIcons = false,
            EnableReverseDns = false
        });
        svc.Dispose();
        svc.Dispose(); // idempotent
        Assert.Throws<ObjectDisposedException>(() => svc.CaptureSnapshot());
        return new WeakReference(svc);
    }

    [Fact]
    public void BandwidthSeriesBuffer_Maintains1m5m1h24hBucketsWithinFixedBounds()
    {
        var buffer = new BandwidthSeriesBuffer();
        var start = new DateTimeOffset(2026, 12, 20, 10, 0, 0, TimeSpan.Zero);

        for (var i = 0; i < 350; i++)
        {
            buffer.AddSample(start.AddSeconds(i), 1000 * i, 500 * i);
        }

        Assert.Equal(BandwidthSeriesBuffer.Capacity1m, buffer.GetSeries(ChartRange.OneMinute).Length);
        Assert.Equal(BandwidthSeriesBuffer.Capacity5m, buffer.GetSeries(ChartRange.FiveMinutes).Length);
        Assert.Equal(35, buffer.GetSeries(ChartRange.OneHour).Length); // 350 / 10s
        Assert.Equal(2, buffer.GetSeries(ChartRange.TwentyFourHours).Length); // 300s full + 50s partial

        buffer.HydrateFromHourlyHistory(
        [
            new TrafficSample(start.AddHours(-2), "a.exe", "a", 3_600_000, 1_800_000)
        ]);
        Assert.NotEmpty(buffer.GetSeries(ChartRange.TwentyFourHours));
    }

    [Fact]
    public void AppManifestAndBinary_UsesAsInvokerAndWindowsGuiSubsystem()
    {
        var root = FindRepoRoot();
        var manifestPath = Path.Combine(root, "src", "Ratewall.App", "app.manifest");
        var manifestXml = File.ReadAllText(manifestPath);
        Assert.Contains("level=\"asInvoker\"", manifestXml, StringComparison.Ordinal);

        var exePath = Path.Combine(root, "src", "Ratewall.App", "bin", "Release", "net10.0-windows", "Ratewall.exe");
        if (File.Exists(exePath))
        {
            using var fs = File.OpenRead(exePath);
            using var br = new BinaryReader(fs);
            fs.Position = 0x3C; // e_lfanew
            var peOffset = br.ReadInt32();
            fs.Position = peOffset + 4 + 20 + 68; // PE sig (4) + COFF header (20) + OptionalHeader.Subsystem offset (68)
            var subsystem = br.ReadUInt16();
            Assert.Equal(2, subsystem); // IMAGE_SUBSYSTEM_WINDOWS_GUI (no console window)
        }
    }

    [Fact]
    public void Themes_ContainNoWoff2OrExternalUrls()
    {
        var root = FindRepoRoot();
        var appDir = Path.Combine(root, "src", "Ratewall.App");
        var sourceFiles = Directory.EnumerateFiles(appDir, "*.*", SearchOption.AllDirectories)
            .Where(f => !f.Contains($"{Path.DirectorySeparatorChar}bin{Path.DirectorySeparatorChar}", StringComparison.OrdinalIgnoreCase) &&
                        !f.Contains($"{Path.DirectorySeparatorChar}obj{Path.DirectorySeparatorChar}", StringComparison.OrdinalIgnoreCase) &&
                        (f.EndsWith(".xaml", StringComparison.OrdinalIgnoreCase) || f.EndsWith(".cs", StringComparison.OrdinalIgnoreCase)));

        foreach (var file in sourceFiles)
        {
            var text = File.ReadAllText(file);
            Assert.DoesNotContain(".woff2", text, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("https://", text, StringComparison.OrdinalIgnoreCase);
            // Allow standard WPF XML namespace URI only (http://schemas.microsoft.com/winfx/2006/xaml)
            var withoutXmlns = text
                .Replace("http://schemas.microsoft.com/winfx/2006/xaml/presentation", "", StringComparison.OrdinalIgnoreCase)
                .Replace("http://schemas.microsoft.com/winfx/2006/xaml", "", StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("http://", withoutXmlns, StringComparison.OrdinalIgnoreCase);
        }
    }

    [Fact]
    public void ComboBoxStyle_RendersItemsInsidePartPopupWithNonZeroHeight()
    {
        var root = FindRepoRoot();
        var darkThemePath = Path.Combine(root, "src", "Ratewall.App", "Themes", "DarkTheme.xaml");
        var controlsPath = Path.Combine(root, "src", "Ratewall.App", "Themes", "Controls.xaml");

        Exception? staException = null;
        var thread = new Thread(() =>
        {
            var dispatcher = Dispatcher.CurrentDispatcher;
            Window? window = null;
            ComboBox? combo = null;
            try
            {
                using var darkStream = File.OpenRead(darkThemePath);
                using var controlsStream = File.OpenRead(controlsPath);
                var darkDict = (ResourceDictionary)XamlReader.Load(darkStream);
                var controlsDict = (ResourceDictionary)XamlReader.Load(controlsStream);

                combo = new ComboBox
                {
                    Width = 220,
                    ItemsSource = new[]
                    {
                        "MONITORING ONLY",
                        "DRY-RUN",
                        "WINDOWS FIREWALL",
                        "ACTIVE FILTER + SHAPER"
                    },
                    SelectedIndex = 0
                };

                window = new Window
                {
                    Width = 320,
                    Height = 220,
                    Left = -20000,
                    Top = -20000,
                    ShowInTaskbar = false,
                    WindowStyle = WindowStyle.None,
                    ShowActivated = false,
                    Content = combo
                };
                window.Resources.MergedDictionaries.Add(darkDict);
                window.Resources.MergedDictionaries.Add(controlsDict);

                window.Show();
                PumpDispatcher(dispatcher, DispatcherPriority.Background);

                combo.IsDropDownOpen = true;
                PumpDispatcher(dispatcher, DispatcherPriority.Background);
                window.UpdateLayout();
                PumpDispatcher(dispatcher, DispatcherPriority.Loaded);

                var popup = combo.Template.FindName("PART_Popup", combo) as Popup;
                Assert.NotNull(popup);
                Assert.True(popup.IsOpen, "Expected PART_Popup.IsOpen to be true.");

                var presenter = combo.Template.FindName("ItemsPresenter", combo) as ItemsPresenter;
                Assert.NotNull(presenter);

                var dropDownBorder = combo.Template.FindName("dropDownBorder", combo) as Border;
                Assert.NotNull(dropDownBorder);
                Assert.True(
                    dropDownBorder.ActualHeight > 60,
                    $"Expected dropDownBorder.ActualHeight > 60, got {dropDownBorder.ActualHeight:0.##}.");

                for (var i = 0; i < 4; i++)
                {
                    var container = combo.ItemContainerGenerator.ContainerFromIndex(i);
                    Assert.IsType<ComboBoxItem>(container);
                }
            }
            catch (Exception ex)
            {
                staException = ex;
            }
            finally
            {
                if (combo is not null)
                {
                    combo.IsDropDownOpen = false;
                }

                window?.Close();
                dispatcher.InvokeShutdown();
            }
        });

        thread.SetApartmentState(ApartmentState.STA);
        thread.Start();
        Assert.True(thread.Join(TimeSpan.FromSeconds(15)), "STA ComboBox regression test timed out.");

        if (staException is not null)
        {
            System.Runtime.ExceptionServices.ExceptionDispatchInfo.Capture(staException).Throw();
        }
    }

    private static void PumpDispatcher(Dispatcher dispatcher, DispatcherPriority priority)
    {
        var frame = new DispatcherFrame();
        dispatcher.BeginInvoke(
            priority,
            new Action(() => frame.Continue = false));
        Dispatcher.PushFrame(frame);
    }

    [Fact]
    public void MainViewModel_AllComboBoxItemSourcesArePublicInstanceProperties()
    {
        var required = new[]
        {
            "AvailableModes",
            "ProtocolFilters",
            "StateFilters",
            "HistoryPeriodOptions",
            "RetentionDayOptions",
            "SpeedPresets"
        };

        foreach (var name in required)
        {
            var prop = typeof(MainViewModel).GetProperty(name, BindingFlags.Public | BindingFlags.Instance);
            Assert.NotNull(prop);
            Assert.True(prop.CanRead, $"Expected '{name}' to be readable for WPF Binding.");
        }

        var root = FindRepoRoot();
        var mainWindowXaml = File.ReadAllText(Path.Combine(root, "src", "Ratewall.App", "MainWindow.xaml"));
        Assert.Contains("WindowState=\"Maximized\"", mainWindowXaml, StringComparison.Ordinal);
        Assert.Contains("Text=\"{Binding PanicBadgeText}\"", mainWindowXaml, StringComparison.Ordinal);
    }

    private static string FindRepoRoot()
    {
        var dir = new DirectoryInfo(Path.GetDirectoryName(Assembly.GetExecutingAssembly().Location)!);
        while (dir is not null)
        {
            if (File.Exists(Path.Combine(dir.FullName, "Ratewall.sln")))
            {
                return dir.FullName;
            }

            dir = dir.Parent;
        }

        throw new DirectoryNotFoundException("Could not locate Ratewall.sln root directory.");
    }
}
