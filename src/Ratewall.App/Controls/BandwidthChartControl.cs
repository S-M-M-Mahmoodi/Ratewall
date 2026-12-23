using System.Globalization;
using System.Windows;
using System.Windows.Input;
using System.Windows.Media;
using Ratewall.App.Models;
using Ratewall.Core.Shaping;

namespace Ratewall.App.Controls;

/// <summary>
/// High-performance live bandwidth chart rendered entirely via OnRender + frozen StreamGeometry.
/// Zero child UIElement allocations per tick.
/// </summary>
public sealed class BandwidthChartControl : FrameworkElement
{
    public static readonly DependencyProperty SamplesProperty = DependencyProperty.Register(
        nameof(Samples),
        typeof(BandwidthPoint[]),
        typeof(BandwidthChartControl),
        new FrameworkPropertyMetadata(Array.Empty<BandwidthPoint>(), FrameworkPropertyMetadataOptions.AffectsRender));

    public static readonly DependencyProperty DownloadColorProperty = DependencyProperty.Register(
        nameof(DownloadColor),
        typeof(Color),
        typeof(BandwidthChartControl),
        new FrameworkPropertyMetadata(Color.FromRgb(56, 189, 248), FrameworkPropertyMetadataOptions.AffectsRender));

    public static readonly DependencyProperty UploadColorProperty = DependencyProperty.Register(
        nameof(UploadColor),
        typeof(Color),
        typeof(BandwidthChartControl),
        new FrameworkPropertyMetadata(Color.FromRgb(167, 139, 250), FrameworkPropertyMetadataOptions.AffectsRender));

    public static readonly DependencyProperty GridColorProperty = DependencyProperty.Register(
        nameof(GridColor),
        typeof(Color),
        typeof(BandwidthChartControl),
        new FrameworkPropertyMetadata(Color.FromRgb(31, 42, 58), FrameworkPropertyMetadataOptions.AffectsRender));

    public static readonly DependencyProperty LabelBrushProperty = DependencyProperty.Register(
        nameof(LabelBrush),
        typeof(Brush),
        typeof(BandwidthChartControl),
        new FrameworkPropertyMetadata(Brushes.Gray, FrameworkPropertyMetadataOptions.AffectsRender));

    public static readonly DependencyProperty PillBackgroundBrushProperty = DependencyProperty.Register(
        nameof(PillBackgroundBrush),
        typeof(Brush),
        typeof(BandwidthChartControl),
        new FrameworkPropertyMetadata(Brushes.Black, FrameworkPropertyMetadataOptions.AffectsRender));

    public BandwidthPoint[] Samples
    {
        get => (BandwidthPoint[])GetValue(SamplesProperty);
        set => SetValue(SamplesProperty, value);
    }

    public Color DownloadColor
    {
        get => (Color)GetValue(DownloadColorProperty);
        set => SetValue(DownloadColorProperty, value);
    }

    public Color UploadColor
    {
        get => (Color)GetValue(UploadColorProperty);
        set => SetValue(UploadColorProperty, value);
    }

    public Color GridColor
    {
        get => (Color)GetValue(GridColorProperty);
        set => SetValue(GridColorProperty, value);
    }

    public Brush LabelBrush
    {
        get => (Brush)GetValue(LabelBrushProperty);
        set => SetValue(LabelBrushProperty, value);
    }

    public Brush PillBackgroundBrush
    {
        get => (Brush)GetValue(PillBackgroundBrushProperty);
        set => SetValue(PillBackgroundBrushProperty, value);
    }

    private readonly Typeface _monoTypeface = new(new FontFamily("Cascadia Mono, Consolas"), FontStyles.Normal, FontWeights.Normal, FontStretches.Normal);
    private double? _hoverX;

    public BandwidthChartControl()
    {
        ClipToBounds = true;
    }

    protected override void OnMouseMove(MouseEventArgs e)
    {
        base.OnMouseMove(e);
        _hoverX = e.GetPosition(this).X;
        InvalidateVisual();
    }

    protected override void OnMouseLeave(MouseEventArgs e)
    {
        base.OnMouseLeave(e);
        _hoverX = null;
        InvalidateVisual();
    }

    protected override void OnRender(DrawingContext dc)
    {
        base.OnRender(dc);

        var width = ActualWidth;
        var height = ActualHeight;
        if (width < 40 || height < 40)
        {
            return;
        }

        const double padLeft = 64;
        const double padRight = 14;
        const double padTop = 14;
        const double padBottom = 22;

        var plotX = padLeft;
        var plotY = padTop;
        var plotW = Math.Max(10, width - padLeft - padRight);
        var plotH = Math.Max(10, height - padTop - padBottom);

        var samples = Samples ?? [];
        long rawPeak = 64 * 1024; // minimum 64 KB/s scale so idle graph looks clean
        for (var i = 0; i < samples.Length; i++)
        {
            if (samples[i].DownloadBps > rawPeak) rawPeak = samples[i].DownloadBps;
            if (samples[i].UploadBps > rawPeak) rawPeak = samples[i].UploadBps;
        }

        var maxY = ComputeNiceScale(rawPeak);
        var dpi = VisualTreeHelper.GetDpi(this).PixelsPerDip;

        // Horizontal grid lines + Y-axis labels
        var gridPen = new Pen(new SolidColorBrush(GridColor), 1);
        gridPen.Freeze();

        const int gridSteps = 4;
        for (var i = 0; i <= gridSteps; i++)
        {
            var ratio = i / (double)gridSteps;
            var y = plotY + plotH - ratio * plotH;
            dc.DrawLine(gridPen, new Point(plotX, y), new Point(plotX + plotW, y));

            var labelVal = (long)(maxY * ratio);
            var text = new FormattedText(
                labelVal == 0 ? "0 B/s" : SpeedLimitPresets.FormatBytesPerSecond(labelVal),
                CultureInfo.InvariantCulture,
                FlowDirection.LeftToRight,
                _monoTypeface,
                10.5,
                LabelBrush,
                dpi);
            dc.DrawText(text, new Point(Math.Max(0, plotX - text.Width - 8), y - text.Height / 2));
        }

        if (samples.Length == 0)
        {
            var emptyText = new FormattedText(
                "Collecting live adapter samples...",
                CultureInfo.InvariantCulture,
                FlowDirection.LeftToRight,
                _monoTypeface,
                12,
                LabelBrush,
                dpi);
            dc.DrawText(emptyText, new Point(plotX + (plotW - emptyText.Width) / 2, plotY + (plotH - emptyText.Height) / 2));
            return;
        }

        var count = samples.Length;
        var stepX = count > 1 ? plotW / (count - 1) : 0;

        // Draw Upload series behind Download
        DrawSeries(dc, samples, isDownload: false, UploadColor, plotX, plotY, plotW, plotH, stepX, maxY);
        DrawSeries(dc, samples, isDownload: true, DownloadColor, plotX, plotY, plotW, plotH, stepX, maxY);

        // X-axis first and last timestamp
        var firstTime = samples[0].Timestamp.ToLocalTime().ToString("HH:mm:ss", CultureInfo.InvariantCulture);
        var lastTime = samples[^1].Timestamp.ToLocalTime().ToString("HH:mm:ss", CultureInfo.InvariantCulture);
        var ftFirst = new FormattedText(firstTime, CultureInfo.InvariantCulture, FlowDirection.LeftToRight, _monoTypeface, 10, LabelBrush, dpi);
        var ftLast = new FormattedText(lastTime, CultureInfo.InvariantCulture, FlowDirection.LeftToRight, _monoTypeface, 10, LabelBrush, dpi);
        dc.DrawText(ftFirst, new Point(plotX, plotY + plotH + 5));
        dc.DrawText(ftLast, new Point(plotX + plotW - ftLast.Width, plotY + plotH + 5));

        // Interactive hover crosshair + readout pill (no child UIElements!)
        if (_hoverX.HasValue && _hoverX.Value >= plotX && _hoverX.Value <= plotX + plotW && count >= 1)
        {
            var idx = count > 1
                ? Math.Clamp((int)Math.Round((_hoverX.Value - plotX) / stepX), 0, count - 1)
                : 0;
            var pt = samples[idx];
            var x = count > 1 ? plotX + idx * stepX : plotX + plotW;

            var crossPen = new Pen(LabelBrush, 1) { DashStyle = DashStyles.Dash };
            crossPen.Freeze();
            dc.DrawLine(crossPen, new Point(x, plotY), new Point(x, plotY + plotH));

            var dlDot = new SolidColorBrush(DownloadColor);
            var ulDot = new SolidColorBrush(UploadColor);
            dlDot.Freeze();
            ulDot.Freeze();

            var dlY = plotY + plotH - Math.Clamp(pt.DownloadBps / (double)maxY, 0, 1) * plotH;
            var ulY = plotY + plotH - Math.Clamp(pt.UploadBps / (double)maxY, 0, 1) * plotH;
            dc.DrawEllipse(dlDot, null, new Point(x, dlY), 3.5, 3.5);
            dc.DrawEllipse(ulDot, null, new Point(x, ulY), 3.5, 3.5);

            var readout = $"{pt.Timestamp.ToLocalTime():HH:mm:ss}   ↓ {SpeedLimitPresets.FormatBytesPerSecond(pt.DownloadBps)}   ↑ {SpeedLimitPresets.FormatBytesPerSecond(pt.UploadBps)}";
            var ft = new FormattedText(readout, CultureInfo.InvariantCulture, FlowDirection.LeftToRight, _monoTypeface, 10.5, LabelBrush, dpi);
            var pillW = ft.Width + 16;
            var pillH = ft.Height + 8;
            var pillX = Math.Clamp(x - pillW / 2, plotX + 2, plotX + plotW - pillW - 2);
            var pillY = plotY + 4;

            var pillRect = new Rect(pillX, pillY, pillW, pillH);
            dc.DrawRoundedRectangle(PillBackgroundBrush, gridPen, pillRect, 5, 5);
            dc.DrawText(ft, new Point(pillX + 8, pillY + 4));
        }
    }

    private static void DrawSeries(
        DrawingContext dc,
        BandwidthPoint[] samples,
        bool isDownload,
        Color color,
        double plotX,
        double plotY,
        double plotW,
        double plotH,
        double stepX,
        long maxY)
    {
        var count = samples.Length;
        var strokeGeo = new StreamGeometry();
        var fillGeo = new StreamGeometry();

        using (var sCtx = strokeGeo.Open())
        using (var fCtx = fillGeo.Open())
        {
            for (var i = 0; i < count; i++)
            {
                var value = isDownload ? samples[i].DownloadBps : samples[i].UploadBps;
                var x = count > 1 ? plotX + i * stepX : plotX + plotW;
                var y = plotY + plotH - Math.Clamp(value / (double)maxY, 0, 1) * plotH;

                if (i == 0)
                {
                    sCtx.BeginFigure(new Point(x, y), false, false);
                    fCtx.BeginFigure(new Point(x, plotY + plotH), true, true);
                    fCtx.LineTo(new Point(x, y), true, false);
                }
                else
                {
                    sCtx.LineTo(new Point(x, y), true, false);
                    fCtx.LineTo(new Point(x, y), true, false);
                }

                if (i == count - 1)
                {
                    fCtx.LineTo(new Point(x, plotY + plotH), true, false);
                }
            }
        }

        strokeGeo.Freeze();
        fillGeo.Freeze();

        var fillBrush = new LinearGradientBrush(
            Color.FromArgb(62, color.R, color.G, color.B),
            Color.FromArgb(4, color.R, color.G, color.B),
            new Point(0, 0),
            new Point(0, 1));
        fillBrush.Freeze();

        var strokeBrush = new SolidColorBrush(color);
        strokeBrush.Freeze();
        var pen = new Pen(strokeBrush, 2.0) { LineJoin = PenLineJoin.Round };
        pen.Freeze();

        dc.DrawGeometry(fillBrush, null, fillGeo);
        dc.DrawGeometry(null, pen, strokeGeo);
    }

    private static long ComputeNiceScale(long peak)
    {
        long[] steps =
        [
            16 * 1024,
            64 * 1024,
            128 * 1024,
            256 * 1024,
            512 * 1024,
            1024 * 1024,
            2 * 1024 * 1024,
            5 * 1024 * 1024,
            10 * 1024 * 1024,
            25 * 1024 * 1024,
            50 * 1024 * 1024,
            100 * 1024 * 1024,
            250 * 1024 * 1024,
            500 * 1024 * 1024,
            1024L * 1024 * 1024
        ];

        foreach (var step in steps)
        {
            if (peak <= step)
            {
                return step;
            }
        }

        return (long)(peak * 1.2);
    }
}
