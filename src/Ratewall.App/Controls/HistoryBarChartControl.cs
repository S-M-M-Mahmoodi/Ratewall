using System.Globalization;
using System.Windows;
using System.Windows.Media;

namespace Ratewall.App.Controls;

public sealed record HistoryBarBucket(string Label, long RxBytes, long TxBytes);

public sealed class HistoryBarChartControl : FrameworkElement
{
    public static readonly DependencyProperty BucketsProperty = DependencyProperty.Register(
        nameof(Buckets),
        typeof(IReadOnlyList<HistoryBarBucket>),
        typeof(HistoryBarChartControl),
        new FrameworkPropertyMetadata(Array.Empty<HistoryBarBucket>(), FrameworkPropertyMetadataOptions.AffectsRender));

    public static readonly DependencyProperty DownloadColorProperty = DependencyProperty.Register(
        nameof(DownloadColor),
        typeof(Color),
        typeof(HistoryBarChartControl),
        new FrameworkPropertyMetadata(Color.FromRgb(56, 189, 248), FrameworkPropertyMetadataOptions.AffectsRender));

    public static readonly DependencyProperty UploadColorProperty = DependencyProperty.Register(
        nameof(UploadColor),
        typeof(Color),
        typeof(HistoryBarChartControl),
        new FrameworkPropertyMetadata(Color.FromRgb(167, 139, 250), FrameworkPropertyMetadataOptions.AffectsRender));

    public static readonly DependencyProperty GridColorProperty = DependencyProperty.Register(
        nameof(GridColor),
        typeof(Color),
        typeof(HistoryBarChartControl),
        new FrameworkPropertyMetadata(Color.FromRgb(31, 42, 58), FrameworkPropertyMetadataOptions.AffectsRender));

    public static readonly DependencyProperty LabelBrushProperty = DependencyProperty.Register(
        nameof(LabelBrush),
        typeof(Brush),
        typeof(HistoryBarChartControl),
        new FrameworkPropertyMetadata(Brushes.Gray, FrameworkPropertyMetadataOptions.AffectsRender));

    public IReadOnlyList<HistoryBarBucket> Buckets
    {
        get => (IReadOnlyList<HistoryBarBucket>)GetValue(BucketsProperty);
        set => SetValue(BucketsProperty, value);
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

    private readonly Typeface _monoTypeface = new(new FontFamily("Cascadia Mono, Consolas"), FontStyles.Normal, FontWeights.Normal, FontStretches.Normal);

    protected override void OnRender(DrawingContext dc)
    {
        base.OnRender(dc);
        var width = ActualWidth;
        var height = ActualHeight;
        if (width < 60 || height < 60)
        {
            return;
        }

        const double padLeft = 64;
        const double padRight = 12;
        const double padTop = 12;
        const double padBottom = 26;

        var plotX = padLeft;
        var plotY = padTop;
        var plotW = Math.Max(20, width - padLeft - padRight);
        var plotH = Math.Max(20, height - padTop - padBottom);

        var gridPen = new Pen(new SolidColorBrush(GridColor), 1);
        gridPen.Freeze();
        var dpi = VisualTreeHelper.GetDpi(this).PixelsPerDip;

        var buckets = Buckets ?? [];
        if (buckets.Count == 0)
        {
            dc.DrawLine(gridPen, new Point(plotX, plotY + plotH), new Point(plotX + plotW, plotY + plotH));
            var empty = new FormattedText(
                "No persisted traffic history yet (exact per-app history populates in Elevated or Dry-Run mode).",
                CultureInfo.InvariantCulture,
                FlowDirection.LeftToRight,
                _monoTypeface,
                11,
                LabelBrush,
                dpi);
            dc.DrawText(empty, new Point(plotX + Math.Max(0, (plotW - empty.Width) / 2), plotY + (plotH - empty.Height) / 2));
            return;
        }

        var maxTotal = Math.Max(1024L, buckets.Max(b => b.RxBytes + b.TxBytes));
        for (var i = 0; i <= 3; i++)
        {
            var ratio = i / 3.0;
            var y = plotY + plotH - ratio * plotH;
            dc.DrawLine(gridPen, new Point(plotX, y), new Point(plotX + plotW, y));
            var lbl = new FormattedText(
                FormatBytes((long)(maxTotal * ratio)),
                CultureInfo.InvariantCulture,
                FlowDirection.LeftToRight,
                _monoTypeface,
                10,
                LabelBrush,
                dpi);
            dc.DrawText(lbl, new Point(Math.Max(0, plotX - lbl.Width - 8), y - lbl.Height / 2));
        }

        var rxBrush = new SolidColorBrush(DownloadColor);
        var txBrush = new SolidColorBrush(UploadColor);
        rxBrush.Freeze();
        txBrush.Freeze();

        var slotW = plotW / buckets.Count;
        var barW = Math.Clamp(slotW * 0.62, 4, 34);
        var labelEvery = Math.Max(1, buckets.Count / 10);

        for (var i = 0; i < buckets.Count; i++)
        {
            var b = buckets[i];
            var x = plotX + i * slotW + (slotW - barW) / 2;
            var rxH = (b.RxBytes / (double)maxTotal) * plotH;
            var txH = (b.TxBytes / (double)maxTotal) * plotH;

            if (rxH > 0.5)
            {
                dc.DrawRoundedRectangle(rxBrush, null, new Rect(x, plotY + plotH - rxH, barW, rxH), 2, 2);
            }

            if (txH > 0.5)
            {
                dc.DrawRoundedRectangle(txBrush, null, new Rect(x, plotY + plotH - rxH - txH, barW, txH), 2, 2);
            }

            if (i % labelEvery == 0 || i == buckets.Count - 1)
            {
                var lbl = new FormattedText(
                    b.Label,
                    CultureInfo.InvariantCulture,
                    FlowDirection.LeftToRight,
                    _monoTypeface,
                    9.5,
                    LabelBrush,
                    dpi);
                dc.DrawText(lbl, new Point(x + barW / 2 - lbl.Width / 2, plotY + plotH + 6));
            }
        }
    }

    public static string FormatBytes(long bytes)
    {
        if (bytes >= 1024L * 1024 * 1024) return $"{bytes / (1024.0 * 1024 * 1024):0.##} GB";
        if (bytes >= 1024L * 1024) return $"{bytes / (1024.0 * 1024):0.##} MB";
        if (bytes >= 1024L) return $"{bytes / 1024.0:0.##} KB";
        return $"{bytes} B";
    }
}
