using DialogHostAvalonia;

namespace v2rayN.Desktop.Views;

public partial class CheckUpdateView : ReactiveUserControl<CheckUpdateViewModel>
{
    public CheckUpdateView()
    {
        InitializeComponent();

        btnCloseDialog.Click += (_, _) => DialogHost.Close(null);

        this.WhenActivated(disposables =>
        {
            this.OneWayBind(ViewModel, vm => vm.CheckUpdateModels, v => v.lstCheckUpdates.ItemsSource).DisposeWith(disposables);

            this.Bind(ViewModel, vm => vm.EnableUpdateViaProxy, v => v.togEnableUpdateViaProxy.IsChecked).DisposeWith(disposables);
            this.BindCommand(ViewModel, vm => vm.CheckOnlyCmd, v => v.btnCheckOnly).DisposeWith(disposables);
            this.BindCommand(ViewModel, vm => vm.CheckUpdateCmd, v => v.btnCheckUpdate).DisposeWith(disposables);

            this.BindCommand(ViewModel, vm => vm.CheckAppUpdateCmd, v => v.btnCheckAppUpdate).DisposeWith(disposables);
            this.BindCommand(ViewModel, vm => vm.ApplyOrDownloadAppUpdateCmd, v => v.btnApplyOrDownloadAppUpdate).DisposeWith(disposables);
            this.BindCommand(ViewModel, vm => vm.IgnoreAppUpdateCmd, v => v.btnIgnoreAppUpdate).DisposeWith(disposables);
            this.BindCommand(ViewModel, vm => vm.SaveUpdateSourceCmd, v => v.btnSaveUpdateSource).DisposeWith(disposables);
        });
    }
}
