using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Interop;

namespace Ratewall.App.Services;

public static class ThemeManager
{
    private const int DwmUseImmersiveDarkMode = 20;

    [DllImport("dwmapi.dll", ExactSpelling = true)]
    private static extern int DwmSetWindowAttribute(nint hwnd, int attr, ref int attrValue, int attrSize);

    public static bool IsDarkTheme { get; private set; } = true;

    public static void ApplyTheme(bool darkMode, Window? window = null)
    {
        IsDarkTheme = darkMode;
        var app = Application.Current;
        if (app is not null)
        {
            var dictionaries = app.Resources.MergedDictionaries;
            var targetUri = new Uri(
                darkMode ? "Themes/DarkTheme.xaml" : "Themes/LightTheme.xaml",
                UriKind.Relative);

            var existingIndex = -1;
            for (var i = 0; i < dictionaries.Count; i++)
            {
                var src = dictionaries[i].Source?.OriginalString ?? string.Empty;
                if (src.EndsWith("DarkTheme.xaml", StringComparison.OrdinalIgnoreCase) ||
                    src.EndsWith("LightTheme.xaml", StringComparison.OrdinalIgnoreCase))
                {
                    existingIndex = i;
                    break;
                }
            }

            var newDict = new ResourceDictionary { Source = targetUri };
            if (existingIndex >= 0)
            {
                dictionaries[existingIndex] = newDict;
            }
            else
            {
                dictionaries.Insert(0, newDict);
            }
        }

        if (window is not null)
        {
            ApplyTitleBarTheme(window, darkMode);
        }
    }

    public static void ApplyTitleBarTheme(Window window, bool darkMode)
    {
        try
        {
            var hwnd = new WindowInteropHelper(window).Handle;
            if (hwnd == nint.Zero)
            {
                return;
            }

            var value = darkMode ? 1 : 0;
            _ = DwmSetWindowAttribute(hwnd, DwmUseImmersiveDarkMode, ref value, sizeof(int));
        }
        catch
        {
            // Non-critical visual enhancement on older builds.
        }
    }
}
