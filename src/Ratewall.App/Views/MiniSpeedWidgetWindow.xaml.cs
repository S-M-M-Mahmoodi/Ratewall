using System.ComponentModel;
using System.Windows;
using System.Windows.Input;
using Ratewall.App.ViewModels;

namespace Ratewall.App.Views;

public partial class MiniSpeedWidgetWindow : Window
{
    private readonly MainViewModel _vm;
    private readonly Action? _onOpenMain;
    private bool _allowRealClose;

    public MiniSpeedWidgetWindow(MainViewModel viewModel, Action? onOpenMain = null)
    {
        InitializeComponent();
        _vm = viewModel;
        _onOpenMain = onOpenMain;
        DataContext = viewModel;
        PositionBottomRight();
    }

    public void PrepareForExplicitExit() => _allowRealClose = true;

    private void PositionBottomRight()
    {
        var workArea = SystemParameters.WorkArea;
        if (workArea.Width > 0 && workArea.Height > 0)
        {
            Left = workArea.Right - Width - 18;
            Top = workArea.Bottom - Height - 18;
        }
    }

    private void OnWidgetMouseLeftButtonDown(object sender, MouseButtonEventArgs e)
    {
        if (e.ChangedButton == MouseButton.Left && e.ButtonState == MouseButtonState.Pressed)
        {
            try
            {
                DragMove();
            }
            catch
            {
                // Ignore rapid drag cancel.
            }
        }
    }

    private void OnWidgetDoubleClick(object sender, MouseButtonEventArgs e) => _onOpenMain?.Invoke();

    private void OnHideClick(object sender, RoutedEventArgs e) => _vm.IsMiniWidgetVisible = false;

    protected override void OnClosing(CancelEventArgs e)
    {
        if (!_allowRealClose)
        {
            e.Cancel = true;
            _vm.IsMiniWidgetVisible = false;
            Hide();
            return;
        }

        base.OnClosing(e);
    }
}
