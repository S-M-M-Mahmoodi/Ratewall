using System.IO;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Media;
using System.Windows.Media.Imaging;

namespace Ratewall.App.Services;

public static class BrandIconGenerator
{
    [DllImport("user32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool DestroyIcon(nint hIcon);

    public static System.Drawing.Icon CreateTrayIcon(int size = 32)
    {
        if (Application.Current is not null)
        {
            try
            {
                var uri = new Uri("pack://application:,,,/Ratewall;component/Assets/Ratewall.ico", UriKind.Absolute);
                var info = Application.GetResourceStream(uri);
                if (info?.Stream is not null)
                {
                    using var stream = info.Stream;
                    return new System.Drawing.Icon(stream, new System.Drawing.Size(size, size));
                }
            }
            catch
            {
                // Fall back to embedded GDI+ vector shield icon when resource is unavailable.
            }
        }

        using var bmp = new System.Drawing.Bitmap(size, size, System.Drawing.Imaging.PixelFormat.Format32bppArgb);
        using (var g = System.Drawing.Graphics.FromImage(bmp))
        {
            g.SmoothingMode = System.Drawing.Drawing2D.SmoothingMode.AntiAlias;
            g.Clear(System.Drawing.Color.Transparent);

            var shieldPoints = new System.Drawing.PointF[]
            {
                new(size * 0.50f, size * 0.08f),
                new(size * 0.88f, size * 0.22f),
                new(size * 0.86f, size * 0.52f),
                new(size * 0.72f, size * 0.78f),
                new(size * 0.50f, size * 0.94f),
                new(size * 0.28f, size * 0.78f),
                new(size * 0.14f, size * 0.52f),
                new(size * 0.12f, size * 0.22f)
            };

            using var bgBrush = new System.Drawing.Drawing2D.LinearGradientBrush(
                new System.Drawing.Rectangle(0, 0, size, size),
                System.Drawing.Color.FromArgb(255, 94, 106, 210),
                System.Drawing.Color.FromArgb(255, 56, 189, 248),
                System.Drawing.Drawing2D.LinearGradientMode.ForwardDiagonal);

            g.FillPolygon(bgBrush, shieldPoints);

            using var pulsePen = new System.Drawing.Pen(System.Drawing.Color.White, Math.Max(2f, size * 0.09f))
            {
                LineJoin = System.Drawing.Drawing2D.LineJoin.Round,
                StartCap = System.Drawing.Drawing2D.LineCap.Round,
                EndCap = System.Drawing.Drawing2D.LineCap.Round
            };

            var pulse = new System.Drawing.PointF[]
            {
                new(size * 0.24f, size * 0.54f),
                new(size * 0.39f, size * 0.54f),
                new(size * 0.46f, size * 0.34f),
                new(size * 0.55f, size * 0.68f),
                new(size * 0.62f, size * 0.54f),
                new(size * 0.76f, size * 0.54f)
            };
            g.DrawLines(pulsePen, pulse);
        }

        var hIcon = bmp.GetHicon();
        try
        {
            using var temp = System.Drawing.Icon.FromHandle(hIcon);
            return (System.Drawing.Icon)temp.Clone();
        }
        finally
        {
            DestroyIcon(hIcon);
        }
    }

    public static ImageSource CreateWindowIcon()
    {
        if (Application.Current is not null)
        {
            try
            {
                var bmp = new BitmapImage();
                bmp.BeginInit();
                bmp.UriSource = new Uri("pack://application:,,,/Ratewall;component/Assets/Ratewall.png", UriKind.Absolute);
                bmp.CacheOption = BitmapCacheOption.OnLoad;
                bmp.EndInit();
                bmp.Freeze();
                return bmp;
            }
            catch
            {
                // Fall back to embedded vector DrawingImage when resource is unavailable.
            }
        }

        var drawing = new DrawingGroup();
        using (var dc = drawing.Open())
        {
            var shield = new StreamGeometry();
            using (var ctx = shield.Open())
            {
                ctx.BeginFigure(new Point(32, 4), true, true);
                ctx.LineTo(new Point(56, 14), true, false);
                ctx.LineTo(new Point(55, 34), true, false);
                ctx.QuadraticBezierTo(new Point(52, 50), new Point(32, 60), true, false);
                ctx.QuadraticBezierTo(new Point(12, 50), new Point(9, 34), true, false);
                ctx.LineTo(new Point(8, 14), true, false);
            }

            shield.Freeze();
            var brush = new LinearGradientBrush(
                Color.FromRgb(94, 106, 210),
                Color.FromRgb(56, 189, 248),
                45);
            brush.Freeze();
            dc.DrawGeometry(brush, null, shield);

            var pulse = new StreamGeometry();
            using (var ctx = pulse.Open())
            {
                ctx.BeginFigure(new Point(16, 34), false, false);
                ctx.LineTo(new Point(25, 34), true, false);
                ctx.LineTo(new Point(30, 21), true, false);
                ctx.LineTo(new Point(36, 44), true, false);
                ctx.LineTo(new Point(40, 34), true, false);
                ctx.LineTo(new Point(48, 34), true, false);
            }

            pulse.Freeze();
            var pen = new Pen(Brushes.White, 4.2)
            {
                StartLineCap = PenLineCap.Round,
                EndLineCap = PenLineCap.Round,
                LineJoin = PenLineJoin.Round
            };
            pen.Freeze();
            dc.DrawGeometry(null, pen, pulse);
        }

        var image = new DrawingImage(drawing);
        image.Freeze();
        return image;
    }

    public static ImageSource? DecodePngBytes(byte[]? pngBytes)
    {
        if (pngBytes is null || pngBytes.Length == 0)
        {
            return null;
        }

        try
        {
            using var ms = new MemoryStream(pngBytes);
            var bmp = new BitmapImage();
            bmp.BeginInit();
            bmp.CacheOption = BitmapCacheOption.OnLoad;
            bmp.StreamSource = ms;
            bmp.EndInit();
            bmp.Freeze();
            return bmp;
        }
        catch
        {
            return null;
        }
    }
}
