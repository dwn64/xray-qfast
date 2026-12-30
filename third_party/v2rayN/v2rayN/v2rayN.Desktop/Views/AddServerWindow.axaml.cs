using ServiceLib.Handler.Fmt;
using v2rayN.Desktop.Base;

namespace v2rayN.Desktop.Views;

public partial class AddServerWindow : WindowBase<AddServerViewModel>
{
    public AddServerWindow()
    {
        InitializeComponent();

        Loaded += Window_Loaded;
        btnCancel.Click += (s, e) => Close();
        cmbNetwork.SelectionChanged += CmbNetwork_SelectionChanged;
        cmbHeaderTypeRaw.SelectionChanged += CmbHeaderTypeRaw_SelectionChanged;
        cmbStreamSecurity.SelectionChanged += CmbStreamSecurity_SelectionChanged;
        btnGUID.Click += btnGUID_Click;
        btnGUID5.Click += btnGUID_Click;
        WireQfastUiEvents();
        WireQfastV2UiEvents();

        cmbCoreType.ItemsSource = Global.CoreTypes.AppendEmpty();
        cmbNetwork.ItemsSource = Global.Networks;

        cmbHeaderTypeRaw.ItemsSource = new List<string> { Global.None, Global.RawHeaderHttp };

        var kcpHeaderTypes = new List<string> { Global.None };
        kcpHeaderTypes.AddRange(Global.KcpHeaderTypes);
        cmbHeaderTypeKcp.ItemsSource = kcpHeaderTypes;

        cmbHeaderTypeXhttp.ItemsSource = Global.XhttpMode;
        cmbHeaderTypeGrpc.ItemsSource = new List<string> { Global.GrpcGunMode, Global.GrpcMultiMode };

        cmbFingerprint.ItemsSource = Global.Fingerprints;
        cmbFingerprint2.ItemsSource = Global.Fingerprints;
        cmbAlpn.ItemsSource = Global.Alpns;

        cmbMuxProtocol4Box.ItemsSource = Global.SingboxMuxs;
        cmbMuxXudpProxyUDP4434Ray.ItemsSource = Global.XudpProxyUDP443Options;

        gridTlsMore.IsVisible = false;

        this.WhenActivated(disposables =>
        {
            this.WhenAnyValue(v => v.ViewModel.SelectedSource)
                .KeepNotNull()
                .Subscribe(InitializeData)
                .DisposeWith(disposables);

            var configTypeBindings = new SingleReplaceableDisposable();
            configTypeBindings.DisposeWith(disposables);

            this.Bind(ViewModel, vm => vm.CoreType, v => v.cmbCoreType.SelectedValue).DisposeWith(disposables);
            this.Bind(ViewModel, vm => vm.SelectedSource.Remarks, v => v.txtRemarks.Text).DisposeWith(disposables);
            this.Bind(ViewModel, vm => vm.SelectedSource.Address, v => v.txtAddress.Text).DisposeWith(disposables);
            this.Bind(ViewModel, vm => vm.SelectedSource.Port, v => v.txtPort.Text).DisposeWith(disposables);

            this.WhenAnyValue(v => v.ViewModel.SelectedSource.ConfigType)
                .Subscribe(configType =>
                {
                    var currentTypeDisposables = new MultipleDisposable();
                    configTypeBindings.Create(currentTypeDisposables);

                    switch (configType)
                    {
                        case EConfigType.VMess:
                            this.Bind(ViewModel, vm => vm.SelectedSource.Password, v => v.txtId.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.AlterId, v => v.txtAlterId.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.VmessSecurity, v => v.cmbSecurity.SelectedValue).DisposeWith(currentTypeDisposables);
                            break;

                        case EConfigType.Shadowsocks:
                            this.Bind(ViewModel, vm => vm.SelectedSource.Password, v => v.txtId3.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.SsMethod, v => v.cmbSecurity3.SelectedValue).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.Uot, v => v.togUotEnabled3.IsChecked).DisposeWith(currentTypeDisposables);
                            break;

                        case EConfigType.SOCKS:
                            this.Bind(ViewModel, vm => vm.SelectedSource.Password, v => v.txtId4.Text)
                                .DisposeWith(disposables);
                            this.Bind(ViewModel, vm => vm.SelectedSource.Username, v => v.txtSecurity4.Text)
                                .DisposeWith(disposables);
                            break;

                        case EConfigType.HTTP:
                            this.Bind(ViewModel, vm => vm.SelectedSource.Password, v => v.txtId4.Text)
                                .DisposeWith(disposables);
                            this.Bind(ViewModel, vm => vm.SelectedSource.Username, v => v.txtSecurity4.Text)
                                .DisposeWith(disposables);
                            this.Bind(ViewModel, vm => vm.HttpHeadersJson, v => v.txtHttpHeadersJson.Text)
                                .DisposeWith(disposables);
                            break;

                        case EConfigType.VLESS:
                            this.Bind(ViewModel, vm => vm.SelectedSource.Password, v => v.txtId5.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.Flow, v => v.cmbFlow5.SelectedValue).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.VlessEncryption, v => v.txtSecurity5.Text).DisposeWith(currentTypeDisposables);
                            break;

                        case EConfigType.Trojan:
                            this.Bind(ViewModel, vm => vm.SelectedSource.Password, v => v.txtId6.Text).DisposeWith(currentTypeDisposables);
                            break;

                        case EConfigType.Hysteria2:
                            this.Bind(ViewModel, vm => vm.SelectedSource.Password, v => v.txtId7.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.SalamanderPass, v => v.txtPath7.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.Ports, v => v.txtPorts7.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.HopInterval, v => v.txtHopInt7.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.UpMbps, v => v.txtUpMbps7.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.DownMbps, v => v.txtDownMbps7.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.Hy2RealmUrl, v => v.txtHy2RealmUrl.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.GeckoMinPacketSize, v => v.txtMinGeckoPacketSize.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.GeckoMaxPacketSize, v => v.txtMaxGeckoPacketSize.Text).DisposeWith(currentTypeDisposables);
                            break;

                        case EConfigType.TUIC:
                            this.Bind(ViewModel, vm => vm.SelectedSource.Username, v => v.txtId8.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.SelectedSource.Password, v => v.txtSecurity8.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.CongestionControl, v => v.cmbCongestionControl8.SelectedValue).DisposeWith(currentTypeDisposables);
                            break;

                        case EConfigType.WireGuard:
                            this.Bind(ViewModel, vm => vm.SelectedSource.Password, v => v.txtId9.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.WgPublicKey, v => v.txtPublicKey9.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.WgPresharedKey, v => v.txtPreSharedKey9.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.WgReserved, v => v.txtPath9.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.WgInterfaceAddress, v => v.txtRequestHost9.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.WgMtu, v => v.txtShortId9.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.WgDns, v => v.txtDns.Text).DisposeWith(currentTypeDisposables);
                            break;

                        case EConfigType.Anytls:
                            this.Bind(ViewModel, vm => vm.SelectedSource.Password, v => v.txtId11.Text).DisposeWith(currentTypeDisposables);
                            break;

                        case EConfigType.Naive:
                            this.Bind(ViewModel, vm => vm.SelectedSource.Username, v => v.txtId12.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.SelectedSource.Password, v => v.txtSecurity12.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.NaiveQuic, v => v.togNaiveQuic12.IsChecked).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.NaiveQuic, v => v.cmbCongestionControl12.IsEnabled).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.CongestionControl, v => v.cmbCongestionControl12.SelectedValue).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.InsecureConcurrency, v => v.txtInsecureConcurrency12.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.Uot, v => v.togUotEnabled12.IsChecked).DisposeWith(currentTypeDisposables);
                            break;

                        case EConfigType.MASQUE:
                            this.Bind(ViewModel, vm => vm.SelectedSource.Username, v => v.txtId14.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.SelectedSource.Password, v => v.txtSecurity14.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.MasquePath, v => v.txtPath14.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.MasqueHeaders, v => v.txtHttpHeaders14.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.WarpPublicKey, v => v.txtWarpPublicKey.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.WarpPrivateKey, v => v.txtWarpPrivateKey.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.WarpAddress, v => v.txtWarpAddress.Text).DisposeWith(currentTypeDisposables);
                            break;

                        case EConfigType.QFast:
                            this.Bind(ViewModel, vm => vm.SelectedSource.Password, v => v.txtQfastPsk.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.QfastCipher, v => v.cmbQfastCipher.SelectedValue).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.CongestionControl, v => v.cmbQfastCongestion.SelectedValue).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.QfastBbrProfile, v => v.cmbQfastBbrProfile.SelectedValue).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.UpMbps, v => v.txtQfastUpMbps.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.DownMbps, v => v.txtQfastDownMbps.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.QfastBrutalLossComp, v => v.togQfastLossComp.IsChecked).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.QfastFecMode, v => v.cmbQfastFecMode.SelectedValue).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.QfastFecProfile, v => v.cmbQfastFecProfile.SelectedValue).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.QfastFecMaxOverhead, v => v.txtQfastFecMaxOverhead.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.QfastFecDataShards, v => v.txtQfastFecD.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.QfastFecParityShards, v => v.txtQfastFecP.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.QfastFecFlushMs, v => v.txtQfastFecFlushMs.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.QfastFecSmallThreshold, v => v.txtQfastFecSmallThreshold.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.QfastFirstPktDup, v => v.togQfastFirstPktDup.IsChecked).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.QfastMtu, v => v.txtQfastMtu.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.QfastReplayWindowSec, v => v.txtQfastReplayWindow.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.QfastKeepAliveSec, v => v.txtQfastKeepAlive.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.QfastIdleTimeoutSec, v => v.txtQfastIdleTimeout.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.QfastUdpIdleTimeoutSec, v => v.txtQfastUdpIdleTimeout.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.QfastStreamWindowMb, v => v.txtQfastStreamWin.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.QfastConnWindowMb, v => v.txtQfastConnWin.Text).DisposeWith(currentTypeDisposables);
                            UpdateQfastUiState();
                            break;

                        case EConfigType.QFastV2:
                            this.Bind(ViewModel, vm => vm.SelectedSource.Password, v => v.txtQfastV2Psk.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.QfastV2Priority, v => v.cmbQfastV2Priority.SelectedValue).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.QfastV2Cipher, v => v.cmbQfastV2Cipher.SelectedValue).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.CongestionControl, v => v.cmbQfastV2Congestion.SelectedValue).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.UpMbps, v => v.txtQfastV2UpMbps.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.DownMbps, v => v.txtQfastV2DownMbps.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.QfastV2BrutalLossComp, v => v.togQfastV2LossComp.IsChecked).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.QfastV2FecMode, v => v.cmbQfastV2FecMode.SelectedValue).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.QfastV2FecMaxOverhead, v => v.txtQfastV2FecMaxOverhead.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.QfastV2MaxMtu, v => v.txtQfastV2MaxMtu.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.QfastV2ReplayWindowSec, v => v.txtQfastV2ReplayWindow.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.QfastV2KeepAliveSec, v => v.txtQfastV2KeepAlive.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.QfastV2IdleTimeoutSec, v => v.txtQfastV2IdleTimeout.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.QfastV2UdpIdleTimeoutSec, v => v.txtQfastV2UdpIdleTimeout.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.QfastV2StreamWindowMb, v => v.txtQfastV2StreamWin.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.QfastV2ConnWindowMb, v => v.txtQfastV2ConnWin.Text).DisposeWith(currentTypeDisposables);
                            UpdateQfastV2UiState();
                            break;
                    }
                })
                .DisposeWith(disposables);

            //mux
            this.Bind(ViewModel, vm => vm.MuxEnabled4Ray, v => v.togMux4Ray.IsChecked).DisposeWith(disposables);
            this.Bind(ViewModel, vm => vm.MuxMaxInnerConns4Ray, v => v.txtMuxMaxInnerConns4Ray.Text).DisposeWith(disposables);
            this.Bind(ViewModel, vm => vm.MuxXudpMaxInnerConns4Ray, v => v.txtMuxXudpMaxInnerConns4Ray.Text).DisposeWith(disposables);
            this.Bind(ViewModel, vm => vm.MuxXudpProxyUDP4434Ray, v => v.cmbMuxXudpProxyUDP4434Ray.SelectedValue).DisposeWith(disposables);
            this.Bind(ViewModel, vm => vm.MuxMaxReuseTimes4Ray, v => v.txtMuxMaxReuseTimes4Ray.Text).DisposeWith(disposables);
            this.Bind(ViewModel, vm => vm.MuxXudpMaxReuseTimes4Ray, v => v.txtMuxXudpMaxReuseTimes4Ray.Text).DisposeWith(disposables);
            this.Bind(ViewModel, vm => vm.MuxEnabled4Ray, v => v.txtMuxMaxInnerConns4Ray.IsEnabled).DisposeWith(disposables);
            this.Bind(ViewModel, vm => vm.MuxEnabled4Ray, v => v.txtMuxXudpMaxInnerConns4Ray.IsEnabled).DisposeWith(disposables);
            this.Bind(ViewModel, vm => vm.MuxEnabled4Ray, v => v.cmbMuxXudpProxyUDP4434Ray.IsEnabled).DisposeWith(disposables);
            this.Bind(ViewModel, vm => vm.MuxEnabled4Ray, v => v.txtMuxMaxReuseTimes4Ray.IsEnabled).DisposeWith(disposables);
            this.Bind(ViewModel, vm => vm.MuxEnabled4Ray, v => v.txtMuxXudpMaxReuseTimes4Ray.IsEnabled).DisposeWith(disposables);

            this.Bind(ViewModel, vm => vm.MuxEnabled4Box, v => v.togMux4Box.IsChecked).DisposeWith(disposables);
            this.Bind(ViewModel, vm => vm.MuxProtocol4Box, v => v.cmbMuxProtocol4Box.SelectedValue).DisposeWith(disposables);
            this.Bind(ViewModel, vm => vm.MuxMaxConnections4Box, v => v.txtMuxMaxConnections4Box.Text).DisposeWith(disposables);
            this.Bind(ViewModel, vm => vm.MuxMinStreams4Box, v => v.txtMuxMinStreams4Box.Text).DisposeWith(disposables);
            this.Bind(ViewModel, vm => vm.MuxMaxStreams4Box, v => v.txtMuxMaxStreams4Box.Text).DisposeWith(disposables);
            this.Bind(ViewModel, vm => vm.MuxPadding4Box, v => v.togMuxPadding4Box.IsChecked).DisposeWith(disposables);
            this.Bind(ViewModel, vm => vm.MuxEnabled4Box, v => v.cmbMuxProtocol4Box.IsEnabled).DisposeWith(disposables);
            this.Bind(ViewModel, vm => vm.MuxEnabled4Box, v => v.txtMuxMaxConnections4Box.IsEnabled).DisposeWith(disposables);
            this.Bind(ViewModel, vm => vm.MuxEnabled4Box, v => v.txtMuxMinStreams4Box.IsEnabled).DisposeWith(disposables);
            this.Bind(ViewModel, vm => vm.MuxEnabled4Box, v => v.txtMuxMaxStreams4Box.IsEnabled).DisposeWith(disposables);
            this.Bind(ViewModel, vm => vm.MuxEnabled4Box, v => v.togMuxPadding4Box.IsEnabled).DisposeWith(disposables);

            this.Bind(ViewModel, vm => vm.Network, v => v.cmbNetwork.SelectedValue).DisposeWith(disposables);
            this.Bind(ViewModel, vm => vm.RawHeaderType, v => v.cmbHeaderTypeRaw.SelectedValue).DisposeWith(disposables);
            this.Bind(ViewModel, vm => vm.Host, v => v.txtRequestHostRaw.Text).DisposeWith(disposables);
            this.Bind(ViewModel, vm => vm.Path, v => v.txtPathRaw.Text).DisposeWith(disposables);

            this.Bind(ViewModel, vm => vm.KcpHeaderType, v => v.cmbHeaderTypeKcp.SelectedValue).DisposeWith(disposables);
            this.Bind(ViewModel, vm => vm.KcpSeed, v => v.txtKcpSeed.Text).DisposeWith(disposables);
            this.Bind(ViewModel, vm => vm.KcpMtu, v => v.txtKcpMtu.Text).DisposeWith(disposables);

            this.Bind(ViewModel, vm => vm.Host, v => v.txtRequestHostWs.Text).DisposeWith(disposables);
            this.Bind(ViewModel, vm => vm.Path, v => v.txtPathWs.Text).DisposeWith(disposables);

            this.Bind(ViewModel, vm => vm.Host, v => v.txtRequestHostHttpupgrade.Text).DisposeWith(disposables);
            this.Bind(ViewModel, vm => vm.Path, v => v.txtPathHttpupgrade.Text).DisposeWith(disposables);

            this.Bind(ViewModel, vm => vm.XhttpMode, v => v.cmbHeaderTypeXhttp.SelectedValue).DisposeWith(disposables);
            this.Bind(ViewModel, vm => vm.Host, v => v.txtRequestHostXhttp.Text).DisposeWith(disposables);
            this.Bind(ViewModel, vm => vm.Path, v => v.txtPathXhttp.Text).DisposeWith(disposables);
            this.Bind(ViewModel, vm => vm.XhttpExtra, v => v.txtExtraXhttp.Text).DisposeWith(disposables);

            this.Bind(ViewModel, vm => vm.GrpcMode, v => v.cmbHeaderTypeGrpc.SelectedValue).DisposeWith(disposables);
            this.Bind(ViewModel, vm => vm.GrpcAuthority, v => v.txtRequestHostGrpc.Text).DisposeWith(disposables);
            this.Bind(ViewModel, vm => vm.GrpcServiceName, v => v.txtPathGrpc.Text).DisposeWith(disposables);

            cmbProviderXdrive.ItemsSource = Global.XdriveProviders;
            this.Bind(ViewModel, vm => vm.XdriveProvider, v => v.cmbProviderXdrive.SelectedValue).DisposeWith(disposables);

            cmbServiceXdrive.ItemsSource = Global.XdriveServices;
            this.Bind(ViewModel, vm => vm.XdriveService, v => v.cmbServiceXdrive.SelectedValue).DisposeWith(disposables);
            this.Bind(ViewModel, vm => vm.XdriveRemoteFolder, v => v.txtRemoteFolderXdrive.Text).DisposeWith(disposables);
            this.Bind(ViewModel, vm => vm.XdriveSecrets, v => v.txtSecretsXdrive.Text).DisposeWith(disposables);
            this.Bind(ViewModel, vm => vm.XdriveS3Endpoint, v => v.txtEndpointXdrive.Text).DisposeWith(disposables);
            this.Bind(ViewModel, vm => vm.XdriveS3Bucket, v => v.txtBucketXdrive.Text).DisposeWith(disposables);
            this.Bind(ViewModel, vm => vm.XdriveS3Region, v => v.txtRegionXdrive.Text).DisposeWith(disposables);
            this.Bind(ViewModel, vm => vm.XdriveS3PathStyle, v => v.togPathStyleXdrive.IsChecked).DisposeWith(disposables);
            this.Bind(ViewModel, vm => vm.XdriveExtra, v => v.txtExtraXdrive.Text).DisposeWith(disposables);

            this.Bind(ViewModel, vm => vm.SelectedSource.StreamSecurity, v => v.cmbStreamSecurity.SelectedValue).DisposeWith(disposables);
            this.Bind(ViewModel, vm => vm.SelectedSource.Sni, v => v.txtSNI.Text).DisposeWith(disposables);
            this.Bind(ViewModel, vm => vm.AllowInsecure, v => v.togAllowInsecure.IsChecked).DisposeWith(disposables);
            this.Bind(ViewModel, vm => vm.SelectedSource.Fingerprint, v => v.cmbFingerprint.Text).DisposeWith(disposables);
            this.Bind(ViewModel, vm => vm.SelectedSource.Alpn, v => v.cmbAlpn.Text).DisposeWith(disposables);
            this.Bind(ViewModel, vm => vm.CertSha, v => v.txtCertSha256Pinning.Text).DisposeWith(disposables);
            this.Bind(ViewModel, vm => vm.CertTip, v => v.labCertPinning.Text).DisposeWith(disposables);
            this.Bind(ViewModel, vm => vm.Cert, v => v.txtCert.Text).DisposeWith(disposables);
            this.Bind(ViewModel, vm => vm.SelectedSource.EchConfigList, v => v.txtEchConfigList.Text).DisposeWith(disposables);
            this.Bind(ViewModel, vm => vm.SelectedSource.VerifyPeerCertByName, v => v.txtVerifyPeerCertByName.Text).DisposeWith(disposables);

            //reality
            this.Bind(ViewModel, vm => vm.SelectedSource.Sni, v => v.txtSNI2.Text).DisposeWith(disposables);
            this.Bind(ViewModel, vm => vm.SelectedSource.Fingerprint, v => v.cmbFingerprint2.Text).DisposeWith(disposables);
            this.Bind(ViewModel, vm => vm.SelectedSource.PublicKey, v => v.txtPublicKey.Text).DisposeWith(disposables);
            this.Bind(ViewModel, vm => vm.SelectedSource.ShortId, v => v.txtShortId.Text).DisposeWith(disposables);
            this.Bind(ViewModel, vm => vm.SelectedSource.SpiderX, v => v.txtSpiderX.Text).DisposeWith(disposables);
            this.Bind(ViewModel, vm => vm.SelectedSource.Mldsa65Verify, v => v.txtMldsa65Verify.Text).DisposeWith(disposables);

            this.Bind(ViewModel, vm => vm.SelectedSource.Finalmask, v => v.txtFinalmask.Text).DisposeWith(disposables);

            this.BindCommand(ViewModel, vm => vm.FetchCertCmd, v => v.btnFetchCert).DisposeWith(disposables);
            this.BindCommand(ViewModel, vm => vm.FetchCertChainCmd, v => v.btnFetchCertChain).DisposeWith(disposables);
            this.BindCommand(ViewModel, vm => vm.SaveCmd, v => v.btnSave).DisposeWith(disposables);
        });
    }

    private void InitializeData(ProfileItem profileItem)
    {
        Title = $"{profileItem.ConfigType}";
        var lstStreamSecurity = new List<string> { string.Empty, Global.StreamSecurity };
        switch (profileItem.ConfigType)
        {
            case EConfigType.VMess:
                gridVMess.IsVisible = true;
                cmbSecurity.ItemsSource = Global.VmessSecurities;
                break;

            case EConfigType.Shadowsocks:
                gridSs.IsVisible = true;
                cmbSecurity3.ItemsSource = AppManager.Instance.GetShadowsocksSecurities(profileItem);
                break;

            case EConfigType.SOCKS:
                gridSocks.IsVisible = true;
                break;

            case EConfigType.HTTP:
                gridSocks.IsVisible = true;
                tbHttpHeaders.IsVisible = true;
                txtHttpHeadersJson.IsVisible = true;
                break;

            case EConfigType.VLESS:
                gridVLESS.IsVisible = true;
                lstStreamSecurity.Add(Global.StreamSecurityReality);
                cmbFlow5.ItemsSource = Global.Flows;
                break;

            case EConfigType.Trojan:
                gridTrojan.IsVisible = true;
                lstStreamSecurity.Add(Global.StreamSecurityReality);
                break;

            case EConfigType.Hysteria2:
                gridHysteria2.IsVisible = true;
                sepa2.IsVisible = false;
                gridTransport.IsVisible = false;
                cmbFingerprint.IsEnabled = false;
                cmbAlpn.IsEnabled = false;
                break;

            case EConfigType.TUIC:
                gridTuic.IsVisible = true;
                sepa2.IsVisible = false;
                gridTransport.IsVisible = false;
                cmbCoreType.IsEnabled = false;
                cmbFingerprint.IsEnabled = false;
                gridFinalmask.IsVisible = false;

                cmbCongestionControl8.ItemsSource = Global.TuicCongestionControls;
                break;

            case EConfigType.WireGuard:
                gridWireguard.IsVisible = true;

                sepa2.IsVisible = false;
                gridTransport.IsVisible = false;
                gridTls.IsVisible = false;

                break;

            case EConfigType.Anytls:
                gridAnytls.IsVisible = true;
                sepa2.IsVisible = false;
                gridTransport.IsVisible = false;
                lstStreamSecurity.Add(Global.StreamSecurityReality);
                cmbCoreType.IsEnabled = false;
                gridFinalmask.IsVisible = false;
                break;

            case EConfigType.Naive:
                gridNaive.IsVisible = true;
                sepa2.IsVisible = false;
                gridTransport.IsVisible = false;
                cmbCoreType.IsEnabled = false;
                gridFinalmask.IsVisible = false;
                cmbFingerprint.IsEnabled = false;
                cmbAlpn.IsEnabled = false;
                togAllowInsecure.IsEnabled = false;

                cmbCongestionControl12.ItemsSource = Global.NaiveCongestionControls;
                break;

            case EConfigType.MASQUE:
                gridMasque.IsVisible = true;
                sepa2.IsVisible = false;
                gridTransport.IsVisible = false;
                lstStreamSecurity.Remove(string.Empty);
                if (string.IsNullOrEmpty(profileItem.StreamSecurity))
                {
                    profileItem.StreamSecurity = lstStreamSecurity.First();
                }
                break;

            case EConfigType.QFast:
                gridQFast.IsVisible = true;
                sepa2.IsVisible = false;
                gridTransport.IsVisible = false;
                gridTls.IsVisible = false;
                gridFinalmask.IsVisible = false;
                cmbCoreType.IsEnabled = false;
                cmbQfastCipher.ItemsSource = Global.QfastCiphers;
                cmbQfastCongestion.ItemsSource = Global.QfastCongestionControls;
                cmbQfastBbrProfile.ItemsSource = Global.QfastBbrProfiles;
                cmbQfastFecMode.ItemsSource = Global.QfastFecModes;
                cmbQfastFecProfile.ItemsSource = Global.QfastFecProfiles;
                expQfastAdvanced.IsExpanded = ViewModel is not null && (
                    !QfastFmt.IsPurePriority(
                        ViewModel.CongestionControl,
                        ViewModel.UpMbps ?? 0,
                        ViewModel.DownMbps ?? 0,
                        QfastFmt.NormalizeCongestion(ViewModel.CongestionControl) == "brutal" && ViewModel.QfastBrutalLossComp,
                        ViewModel.QfastFecMode,
                        ViewModel.QfastFecProfile,
                        ViewModel.QfastFecMaxOverhead,
                        ViewModel.QfastFecFlushMs,
                        ViewModel.QfastFecSmallThreshold,
                        ViewModel.QfastFirstPktDup)
                    || ViewModel.QfastMtu != QfastFmt.DefaultMtu
                    || ViewModel.QfastKeepAliveSec != QfastFmt.DefaultKeepAliveSec
                    || ViewModel.QfastIdleTimeoutSec != QfastFmt.DefaultIdleTimeoutSec
                    || ViewModel.QfastUdpIdleTimeoutSec != QfastFmt.DefaultUdpIdleTimeoutSec
                    || ViewModel.QfastStreamWindowMb > 0
                    || ViewModel.QfastConnWindowMb > 0
                    || ViewModel.QfastReplayWindowSec != QfastFmt.DefaultReplayWindowSec);
                UpdateQfastUiState();
                break;

            case EConfigType.QFastV2:
                gridQFastV2.IsVisible = true;
                sepa2.IsVisible = false;
                gridTransport.IsVisible = false;
                gridTls.IsVisible = false;
                gridFinalmask.IsVisible = false;
                cmbCoreType.IsEnabled = false;
                cmbQfastV2Priority.ItemsSource = Global.QfastV2Priorities;
                cmbQfastV2Cipher.ItemsSource = Global.QfastV2Ciphers;
                cmbQfastV2Congestion.ItemsSource = Global.QfastV2CongestionControls;
                cmbQfastV2FecMode.ItemsSource = Global.QfastV2FecModes;
                expQfastV2Advanced.IsExpanded = ViewModel is not null && (
                    QfastV2Fmt.NormalizeCongestion(ViewModel.CongestionControl) != QfastV2Fmt.DefaultCongestion
                    || (ViewModel.UpMbps ?? 0) > 0
                    || (ViewModel.DownMbps ?? 0) > 0
                    || (QfastV2Fmt.NormalizeCongestion(ViewModel.CongestionControl) == "brutal" && ViewModel.QfastV2BrutalLossComp)
                    || QfastV2Fmt.NormalizeFecMode(ViewModel.QfastV2FecMode) != QfastV2Fmt.DefaultFecMode
                    || ViewModel.QfastV2FecMaxOverhead > 0
                    || (ViewModel.QfastV2MaxMtu != QfastV2Fmt.DefaultMaxMtu && ViewModel.QfastV2MaxMtu != QfastV2Fmt.DefaultMaxMtuValue)
                    || ViewModel.QfastV2KeepAliveSec != QfastV2Fmt.DefaultKeepAliveSec
                    || ViewModel.QfastV2IdleTimeoutSec != QfastV2Fmt.DefaultIdleTimeoutSec
                    || ViewModel.QfastV2UdpIdleTimeoutSec != QfastV2Fmt.DefaultUdpIdleTimeoutSec
                    || ViewModel.QfastV2StreamWindowMb > 0
                    || ViewModel.QfastV2ConnWindowMb > 0
                    || ViewModel.QfastV2ReplayWindowSec != QfastV2Fmt.DefaultReplayWindowSec);
                UpdateQfastV2UiState();
                break;
        }

        // Keep the mux editor reachable when the stored profile has mux enabled on a type that does not support it,
        // otherwise the user has no way to turn it off.
        var muxExtra = profileItem.GetMuxExtra();
        var mux4Ray = Global.XrayMuxSupportConfigType.Contains(profileItem.ConfigType) || muxExtra.Xray?.Enabled == true;
        var mux4Sbox = Global.SingboxMuxSupportConfigType.Contains(profileItem.ConfigType) || muxExtra.SingBox?.Enabled == true;
        gridMux.IsVisible = mux4Ray || mux4Sbox;
        stkMux4Ray.IsVisible = stkMuxSetting4Ray.IsVisible = mux4Ray;
        stkMux4Box.IsVisible = stkMuxSetting4Box.IsVisible = mux4Sbox;

        cmbStreamSecurity.ItemsSource = lstStreamSecurity;
        cmbStreamSecurity.SelectedItem = profileItem.StreamSecurity;
    }

    private void Window_Loaded(object? sender, RoutedEventArgs e)
    {
        txtRemarks.Focus();
    }

    private void CmbNetwork_SelectionChanged(object? sender, SelectionChangedEventArgs e)
    {
        SetTransportGridVisibility();
    }

    private void CmbHeaderTypeRaw_SelectionChanged(object? sender, SelectionChangedEventArgs e)
    {
        SetRawHttpFieldsVisibility();
    }

    private void CmbStreamSecurity_SelectionChanged(object? sender, SelectionChangedEventArgs e)
    {
        var security = cmbStreamSecurity.SelectedItem?.ToString();
        if (security == Global.StreamSecurityReality)
        {
            gridRealityMore.IsVisible = true;
            gridTlsMore.IsVisible = false;
        }
        else if (security == Global.StreamSecurity)
        {
            gridRealityMore.IsVisible = false;
            gridTlsMore.IsVisible = true;
        }
        else
        {
            gridRealityMore.IsVisible = false;
            gridTlsMore.IsVisible = false;
        }
    }

    private void btnGUID_Click(object? sender, RoutedEventArgs e)
    {
        txtId.Text =
        txtId5.Text = Utils.GetGuid();
    }

    private void SetTransportGridVisibility()
    {
        var network = cmbNetwork.SelectedItem?.ToString();
        if (network.IsNullOrEmpty())
        {
            network = Global.DefaultNetwork;
        }

        gridTransportRaw.IsVisible = false;
        gridTransportKcp.IsVisible = false;
        gridTransportWs.IsVisible = false;
        gridTransportHttpupgrade.IsVisible = false;
        gridTransportXhttp.IsVisible = false;
        gridTransportGrpc.IsVisible = false;
        gridTransportXdrive.IsVisible = false;

        switch (network)
        {
            case nameof(ETransport.raw):
                gridTransportRaw.IsVisible = true;
                break;

            case nameof(ETransport.kcp):
                gridTransportKcp.IsVisible = true;
                break;

            case nameof(ETransport.ws):
                gridTransportWs.IsVisible = true;
                break;

            case nameof(ETransport.httpupgrade):
                gridTransportHttpupgrade.IsVisible = true;
                break;

            case nameof(ETransport.xhttp):
                gridTransportXhttp.IsVisible = true;
                break;

            case nameof(ETransport.grpc):
                gridTransportGrpc.IsVisible = true;
                break;

            case nameof(ETransport.xdrive):
                gridTransportXdrive.IsVisible = true;
                break;

            default:
                gridTransportRaw.IsVisible = true;
                break;
        }

        SetRawHttpFieldsVisibility();
    }

    private void SetRawHttpFieldsVisibility()
    {
        var network = cmbNetwork.SelectedItem?.ToString();
        if (network.IsNullOrEmpty())
        {
            network = Global.DefaultNetwork;
        }

        var rawHeaderType = cmbHeaderTypeRaw.SelectedItem?.ToString();
        var showRawHttpFields = network == nameof(ETransport.raw)
                                && rawHeaderType == Global.RawHeaderHttp;
        gridTransportRawHttp.IsVisible = showRawHttpFields;
    }

    private const string QfastPriorityZeroRetx = "尽可能零重传";
    private const string QfastPriorityBandwidth = "尽可能高带宽";
    private const string QfastPriorityCustom = "自定义";
    private bool _suppressQfastPrioritySync;

    private void WireQfastUiEvents()
    {
        cmbQfastPriority.SelectionChanged += (_, _) =>
        {
            if (_suppressQfastPrioritySync)
            {
                return;
            }
            var selected = cmbQfastPriority.SelectedItem?.ToString();
            if (selected == QfastPriorityZeroRetx)
            {
                ApplyQfastPriority(QfastFmt.DefaultPriority);
            }
            else if (selected == QfastPriorityBandwidth)
            {
                ApplyQfastPriority(QfastFmt.PriorityBandwidth);
            }
        };

        cmbQfastCongestion.SelectionChanged += (_, _) => UpdateQfastUiState();
        cmbQfastFecMode.SelectionChanged += (_, _) => UpdateQfastUiState();
        cmbQfastFecProfile.SelectionChanged += (_, _) => UpdateQfastUiState();

        txtQfastUpMbps.TextChanged += (_, _) => UpdateQfastUiState();
        txtQfastDownMbps.TextChanged += (_, _) => UpdateQfastUiState();
        txtQfastFecMaxOverhead.TextChanged += (_, _) => UpdateQfastUiState();
        txtQfastFecFlushMs.TextChanged += (_, _) => UpdateQfastUiState();
        txtQfastFecSmallThreshold.TextChanged += (_, _) => UpdateQfastUiState();
        togQfastLossComp.IsCheckedChanged += (_, _) => UpdateQfastUiState();
        togQfastFirstPktDup.IsCheckedChanged += (_, _) => UpdateQfastUiState();

        btnQfastResetAdvanced.Click += (_, _) =>
        {
            if (ViewModel is null)
            {
                return;
            }
            var keepPriority = QfastFmt.InferPriority(ViewModel.CongestionControl, ViewModel.QfastFecMode, ViewModel.QfastFecProfile)
                ?? (QfastFmt.NormalizeCongestion(ViewModel.CongestionControl) == QfastFmt.CongestionAutoBandwidth
                    ? QfastFmt.PriorityBandwidth
                    : QfastFmt.DefaultPriority);
            ViewModel.QfastMtu = QfastFmt.DefaultMtu;
            ViewModel.QfastKeepAliveSec = QfastFmt.DefaultKeepAliveSec;
            ViewModel.QfastIdleTimeoutSec = QfastFmt.DefaultIdleTimeoutSec;
            ViewModel.QfastUdpIdleTimeoutSec = QfastFmt.DefaultUdpIdleTimeoutSec;
            ViewModel.QfastStreamWindowMb = QfastFmt.DefaultStreamWindowMb;
            ViewModel.QfastConnWindowMb = QfastFmt.DefaultConnWindowMb;
            ViewModel.QfastReplayWindowSec = QfastFmt.DefaultReplayWindowSec;
            ApplyQfastPriority(keepPriority);
        };
    }

    private void ApplyQfastPriority(string priority)
    {
        if (ViewModel is null)
        {
            return;
        }
        var isBandwidth = priority == QfastFmt.PriorityBandwidth;
        ViewModel.CongestionControl = isBandwidth ? QfastFmt.CongestionAutoBandwidth : QfastFmt.DefaultCongestion;
        ViewModel.QfastBbrProfile = QfastFmt.DefaultBbrProfile;
        ViewModel.QfastBrutalLossComp = false;
        ViewModel.UpMbps = 0;
        ViewModel.DownMbps = 0;
        ViewModel.QfastFecMode = QfastFmt.DefaultFecMode;
        ViewModel.QfastFecProfile = isBandwidth ? QfastFmt.FecProfileBandwidth : QfastFmt.DefaultFecProfile;
        ViewModel.QfastFecMaxOverhead = QfastFmt.DefaultFecMaxOverhead;
        ViewModel.QfastFecFlushMs = QfastFmt.DefaultFecFlushMs;
        ViewModel.QfastFecSmallThreshold = QfastFmt.DefaultFecSmallThreshold;
        ViewModel.QfastFirstPktDup = true;
        if (ViewModel.QfastStreamWindowMb == 8 && ViewModel.QfastConnWindowMb == 20)
        {
            ViewModel.QfastStreamWindowMb = QfastFmt.DefaultStreamWindowMb;
            ViewModel.QfastConnWindowMb = QfastFmt.DefaultConnWindowMb;
        }
        UpdateQfastUiState();
    }

    private void UpdateQfastUiState()
    {
        var cc = QfastFmt.NormalizeCongestion(cmbQfastCongestion.SelectedItem?.ToString() ?? ViewModel?.CongestionControl);
        var fecMode = QfastFmt.NormalizeFecMode(cmbQfastFecMode.SelectedItem?.ToString() ?? ViewModel?.QfastFecMode);
        var fecProf = QfastFmt.NormalizeFecProfile(cmbQfastFecProfile.SelectedItem?.ToString() ?? ViewModel?.QfastFecProfile);

        var isBbr = cc == "bbr";
        var isBrutal = cc == "brutal";
        lblQfastBbrProfile.IsVisible = isBbr;
        cmbQfastBbrProfile.IsVisible = isBbr;
        lblQfastLossComp.IsVisible = isBrutal;
        togQfastLossComp.IsVisible = isBrutal;

        pnlQfastFecAuto.IsVisible = fecMode == "auto";
        pnlQfastFecFixed.IsVisible = fecMode == "fixed";
        pnlQfastFecCommon.IsVisible = fecMode != "off";

        var up = int.TryParse(txtQfastUpMbps.Text, out var upV) ? Math.Max(0, upV) : 0;
        var dn = int.TryParse(txtQfastDownMbps.Text, out var dnV) ? Math.Max(0, dnV) : 0;
        var maxOh = int.TryParse(txtQfastFecMaxOverhead.Text, out var ohV) ? Math.Max(0, ohV) : 0;
        var flushMs = int.TryParse(txtQfastFecFlushMs.Text, out var flV) && flV > 0 ? flV : 0;
        var smallB = int.TryParse(txtQfastFecSmallThreshold.Text, out var smV) && smV > 0 ? smV : QfastFmt.DefaultFecSmallThreshold;
        var firstPktDup = togQfastFirstPktDup.IsChecked ?? true;
        var lossComp = isBrutal && (togQfastLossComp.IsChecked ?? false);

        var inferredPriority = QfastFmt.InferPriority(cc, fecMode, fecProf);
        var isPurePriority = QfastFmt.IsPurePriority(cc, up, dn, lossComp, fecMode, fecProf, maxOh, flushMs, smallB, firstPktDup);
        var bwActive = isPurePriority && inferredPriority == QfastFmt.PriorityBandwidth;

        _suppressQfastPrioritySync = true;
        try
        {
            if (isPurePriority)
            {
                cmbQfastPriority.ItemsSource = new[] { QfastPriorityZeroRetx, QfastPriorityBandwidth };
                cmbQfastPriority.SelectedItem = bwActive ? QfastPriorityBandwidth : QfastPriorityZeroRetx;
            }
            else
            {
                cmbQfastPriority.ItemsSource = new[] { QfastPriorityZeroRetx, QfastPriorityBandwidth, QfastPriorityCustom };
                cmbQfastPriority.SelectedItem = QfastPriorityCustom;
            }
        }
        finally
        {
            _suppressQfastPrioritySync = false;
        }
    }

    private void WireQfastV2UiEvents()
    {
        cmbQfastV2Congestion.SelectionChanged += (_, _) => UpdateQfastV2UiState();
        cmbQfastV2FecMode.SelectionChanged += (_, _) => UpdateQfastV2UiState();

        btnQfastV2ResetAdvanced.Click += (_, _) =>
        {
            if (ViewModel is null)
            {
                return;
            }
            ViewModel.CongestionControl = QfastV2Fmt.DefaultCongestion;
            ViewModel.UpMbps = 0;
            ViewModel.DownMbps = 0;
            ViewModel.QfastV2BrutalLossComp = false;
            ViewModel.QfastV2FecMode = QfastV2Fmt.DefaultFecMode;
            ViewModel.QfastV2FecMaxOverhead = QfastV2Fmt.DefaultFecMaxOverhead;
            ViewModel.QfastV2MaxMtu = QfastV2Fmt.DefaultMaxMtu;
            ViewModel.QfastV2KeepAliveSec = QfastV2Fmt.DefaultKeepAliveSec;
            ViewModel.QfastV2IdleTimeoutSec = QfastV2Fmt.DefaultIdleTimeoutSec;
            ViewModel.QfastV2UdpIdleTimeoutSec = QfastV2Fmt.DefaultUdpIdleTimeoutSec;
            ViewModel.QfastV2StreamWindowMb = QfastV2Fmt.DefaultStreamWindowMb;
            ViewModel.QfastV2ConnWindowMb = QfastV2Fmt.DefaultConnWindowMb;
            ViewModel.QfastV2ReplayWindowSec = QfastV2Fmt.DefaultReplayWindowSec;
            UpdateQfastV2UiState();
        };
    }

    private void UpdateQfastV2UiState()
    {
        var cc = QfastV2Fmt.NormalizeCongestion(cmbQfastV2Congestion.SelectedItem?.ToString() ?? ViewModel?.CongestionControl);
        var fecMode = QfastV2Fmt.NormalizeFecMode(cmbQfastV2FecMode.SelectedItem?.ToString() ?? ViewModel?.QfastV2FecMode);

        var isBrutal = cc == "brutal";
        lblQfastV2LossComp.IsVisible = isBrutal;
        togQfastV2LossComp.IsVisible = isBrutal;

        pnlQfastV2FecAuto.IsVisible = fecMode == "auto";
    }
}
