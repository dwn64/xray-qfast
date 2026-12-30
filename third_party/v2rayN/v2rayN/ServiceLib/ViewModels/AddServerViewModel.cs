namespace ServiceLib.ViewModels;

public partial class AddServerViewModel : MyReactiveObject, ICloseable
{
    public event EventHandler? RequestClose;

    [Reactive]
    public partial ProfileItem SelectedSource { get; set; }

    [Reactive]
    public partial string? CoreType { get; set; }

    [Reactive]
    public partial bool AllowInsecure { get; set; }

    private bool _muxAutoEnabledByXdrive;

    [Reactive]
    public partial string Cert { get; set; }

    [Reactive]
    public partial string CertTip { get; set; }

    [Reactive]
    public partial string CertSha { get; set; }

    [Reactive]
    public partial string SalamanderPass { get; set; }

    [Reactive]
    public partial int AlterId { get; set; }

    [Reactive]
    public partial string Ports { get; set; }

    [Reactive]
    public partial int? UpMbps { get; set; }

    [Reactive]
    public partial int? DownMbps { get; set; }

    [Reactive]
    public partial string HopInterval { get; set; }

    [Reactive]
    public partial string Flow { get; set; }

    [Reactive]
    public partial string VmessSecurity { get; set; }

    [Reactive]
    public partial string VlessEncryption { get; set; }

    [Reactive]
    public partial string SsMethod { get; set; }

    [Reactive]
    public partial string WgPublicKey { get; set; }

    [Reactive]
    public partial string WgPresharedKey { get; set; }

    [Reactive]
    public partial string WgInterfaceAddress { get; set; }

    [Reactive]
    public partial string WgReserved { get; set; }

    [Reactive]
    public partial int WgMtu { get; set; }

    [Reactive]
    public partial string WgDns { get; set; }

    [Reactive]
    public partial bool Uot { get; set; }

    [Reactive]
    public partial string CongestionControl { get; set; }

    [Reactive]
    public partial int? InsecureConcurrency { get; set; }

    [Reactive]
    public partial bool NaiveQuic { get; set; }

    [Reactive]
    public partial string HttpHeadersJson { get; set; }

    [Reactive]
    public partial string Hy2RealmUrl { get; set; }

    [Reactive]
    public partial int GeckoMinPacketSize { get; set; }

    [Reactive]
    public partial int GeckoMaxPacketSize { get; set; }

    [Reactive]
    public partial string MasquePath { get; set; }

    [Reactive]
    public partial string MasqueHeaders { get; set; }

    [Reactive]
    public partial string QfastCipher { get; set; }

    [Reactive]
    public partial string QfastBbrProfile { get; set; }

    [Reactive]
    public partial bool QfastBrutalLossComp { get; set; }

    [Reactive]
    public partial string QfastFecMode { get; set; }

    [Reactive]
    public partial string QfastFecProfile { get; set; }

    [Reactive]
    public partial int QfastFecMaxOverhead { get; set; }

    [Reactive]
    public partial int QfastFecDataShards { get; set; }

    [Reactive]
    public partial int QfastFecParityShards { get; set; }

    [Reactive]
    public partial int QfastFecFlushMs { get; set; }

    [Reactive]
    public partial int QfastFecSmallThreshold { get; set; }

    [Reactive]
    public partial bool QfastFirstPktDup { get; set; }

    [Reactive]
    public partial int QfastMtu { get; set; }

    [Reactive]
    public partial int QfastReplayWindowSec { get; set; }

    [Reactive]
    public partial int QfastKeepAliveSec { get; set; }

    [Reactive]
    public partial int QfastIdleTimeoutSec { get; set; }

    [Reactive]
    public partial int QfastUdpIdleTimeoutSec { get; set; }

    [Reactive]
    public partial int QfastStreamWindowMb { get; set; }

    [Reactive]
    public partial int QfastConnWindowMb { get; set; }

    [Reactive]
    public partial string QfastV2Cipher { get; set; }

    [Reactive]
    public partial string QfastV2Priority { get; set; }

    [Reactive]
    public partial bool QfastV2BrutalLossComp { get; set; }

    [Reactive]
    public partial string QfastV2FecMode { get; set; }

    [Reactive]
    public partial int QfastV2FecMaxOverhead { get; set; }

    [Reactive]
    public partial int QfastV2MaxMtu { get; set; }

    [Reactive]
    public partial int QfastV2ReplayWindowSec { get; set; }

    [Reactive]
    public partial int QfastV2KeepAliveSec { get; set; }

    [Reactive]
    public partial int QfastV2IdleTimeoutSec { get; set; }

    [Reactive]
    public partial int QfastV2UdpIdleTimeoutSec { get; set; }

    [Reactive]
    public partial int QfastV2StreamWindowMb { get; set; }

    [Reactive]
    public partial int QfastV2ConnWindowMb { get; set; }

    [Reactive]
    public partial string WarpPublicKey { get; set; }

    [Reactive]
    public partial string WarpPrivateKey { get; set; }

    [Reactive]
    public partial string WarpAddress { get; set; }

    [Reactive]
    public partial string Network { get; set; }

    [Reactive]
    public partial string RawHeaderType { get; set; }

    [Reactive]
    public partial string Host { get; set; }

    [Reactive]
    public partial string Path { get; set; }

    [Reactive]
    public partial string XhttpMode { get; set; }

    [Reactive]
    public partial string XhttpExtra { get; set; }

    [Reactive]
    public partial string GrpcAuthority { get; set; }

    [Reactive]
    public partial string GrpcServiceName { get; set; }

    [Reactive]
    public partial string GrpcMode { get; set; }

    [Reactive]
    public partial string KcpHeaderType { get; set; }

    [Reactive]
    public partial string KcpSeed { get; set; }

    [Reactive]
    public partial int? KcpMtu { get; set; }

    [Reactive]
    public partial string XdriveProvider { get; set; }

    [Reactive]
    public partial string XdriveService { get; set; }

    [Reactive]
    public partial string XdriveRemoteFolder { get; set; }

    [Reactive]
    public partial string XdriveSecrets { get; set; }

    [Reactive]
    public partial string XdriveS3Endpoint { get; set; }

    [Reactive]
    public partial string XdriveS3Region { get; set; }

    [Reactive]
    public partial string XdriveS3Bucket { get; set; }

    [Reactive]
    public partial bool? XdriveS3PathStyle { get; set; }

    [Reactive]
    public partial string XdriveExtra { get; set; }

    [Reactive]
    public partial bool MuxEnabled4Ray { get; set; }

    [Reactive]
    public partial int? MuxMaxInnerConns4Ray { get; set; }

    [Reactive]
    public partial int? MuxXudpMaxInnerConns4Ray { get; set; }

    [Reactive]
    public partial string? MuxXudpProxyUDP4434Ray { get; set; }

    [Reactive]
    public partial int? MuxMaxReuseTimes4Ray { get; set; }

    [Reactive]
    public partial int? MuxXudpMaxReuseTimes4Ray { get; set; }

    [Reactive]
    public partial bool MuxEnabled4Box { get; set; }

    [Reactive]
    public partial string? MuxProtocol4Box { get; set; }

    [Reactive]
    public partial int? MuxMaxConnections4Box { get; set; }

    [Reactive]
    public partial int? MuxMinStreams4Box { get; set; }

    [Reactive]
    public partial int? MuxMaxStreams4Box { get; set; }

    [Reactive]
    public partial bool MuxPadding4Box { get; set; }

    public string TransportHeaderType
    {
        get => SelectedSource.GetNetwork() switch
        {
            nameof(ETransport.raw) => RawHeaderType,
            nameof(ETransport.kcp) => KcpHeaderType,
            nameof(ETransport.xhttp) => XhttpMode,
            nameof(ETransport.grpc) => GrpcMode,
            nameof(ETransport.xdrive) => XdriveService,
            _ => string.Empty,
        };
        set
        {
            switch (SelectedSource.GetNetwork())
            {
                case nameof(ETransport.raw):
                    RawHeaderType = value;
                    break;

                case nameof(ETransport.kcp):
                    KcpHeaderType = value;
                    break;

                case nameof(ETransport.xhttp):
                    XhttpMode = value;
                    break;

                case nameof(ETransport.grpc):
                    GrpcMode = value;
                    break;

                case nameof(ETransport.xdrive):
                    XdriveService = value;
                    break;
            }
            this.RaisePropertyChanged();
        }
    }

    public string TransportHost
    {
        get => SelectedSource.GetNetwork() switch
        {
            nameof(ETransport.raw) => Host,
            nameof(ETransport.ws) => Host,
            nameof(ETransport.httpupgrade) => Host,
            nameof(ETransport.xhttp) => Host,
            nameof(ETransport.grpc) => GrpcAuthority,
            nameof(ETransport.xdrive) => XdriveS3Endpoint,
            _ => string.Empty,
        };
        set
        {
            switch (SelectedSource.GetNetwork())
            {
                case nameof(ETransport.raw):
                case nameof(ETransport.ws):
                case nameof(ETransport.httpupgrade):
                case nameof(ETransport.xhttp):
                    Host = value;
                    break;

                case nameof(ETransport.grpc):
                    GrpcAuthority = value;
                    break;

                case nameof(ETransport.xdrive):
                    XdriveS3Endpoint = value;
                    break;
            }
            this.RaisePropertyChanged();
        }
    }

    public string TransportPath
    {
        get => SelectedSource.GetNetwork() switch
        {
            nameof(ETransport.kcp) => KcpSeed,
            nameof(ETransport.ws) => Path,
            nameof(ETransport.httpupgrade) => Path,
            nameof(ETransport.xhttp) => Path,
            nameof(ETransport.grpc) => GrpcServiceName,
            nameof(ETransport.xdrive) => XdriveRemoteFolder,
            _ => string.Empty,
        };
        set
        {
            switch (SelectedSource.GetNetwork())
            {
                case nameof(ETransport.kcp):
                    KcpSeed = value;
                    break;

                case nameof(ETransport.ws):
                case nameof(ETransport.httpupgrade):
                case nameof(ETransport.xhttp):
                    Path = value;
                    break;

                case nameof(ETransport.grpc):
                    GrpcServiceName = value;
                    break;

                case nameof(ETransport.xdrive):
                    XdriveRemoteFolder = value;
                    break;
            }
            this.RaisePropertyChanged();
        }
    }

    public string TransportExtraText
    {
        get => SelectedSource.GetNetwork() switch
        {
            nameof(ETransport.xhttp) => XhttpExtra,
            nameof(ETransport.xdrive) => XdriveExtra,
            _ => string.Empty,
        };
        set
        {
            switch (SelectedSource.GetNetwork())
            {
                case nameof(ETransport.xhttp):
                    XhttpExtra = value;
                    break;

                case nameof(ETransport.xdrive):
                    XdriveExtra = value;
                    break;
            }
            this.RaisePropertyChanged();
        }
    }

    public ReactiveCommand<RxVoid, RxVoid> FetchCertCmd { get; }
    public ReactiveCommand<RxVoid, RxVoid> FetchCertChainCmd { get; }
    public ReactiveCommand<RxVoid, RxVoid> SaveCmd { get; }

    public AddServerViewModel(ProfileItem profileItem)
    {
        _config = ConfigTextHandler.Config;

        FetchCertCmd = ReactiveCommand.CreateFromTask(async () =>
        {
            await FetchCert();
        });
        FetchCertChainCmd = ReactiveCommand.CreateFromTask(async () =>
        {
            await FetchCertChain();
        });
        SaveCmd = ReactiveCommand.CreateFromTask(async () =>
        {
            await SaveServerAsync();
        });
        this.WhenAnyValue(x => x.Cert)
            .Subscribe(_ => UpdateCertTip());

        this.WhenAnyValue(x => x.CertSha)
            .Subscribe(_ => UpdateCertTip());

        this.WhenAnyValue(x => x.Network)
            .Subscribe(network =>
            {
                if (SelectedSource != null && !network.IsNullOrEmpty())
                {
                    SelectedSource.Network = network;
                }
                if (network == nameof(ETransport.xdrive))
                {
                    if (!MuxEnabled4Ray)
                    {
                        MuxEnabled4Ray = true;
                        _muxAutoEnabledByXdrive = true;
                    }
                }
                else if (_muxAutoEnabledByXdrive)
                {
                    MuxEnabled4Ray = false;
                    _muxAutoEnabledByXdrive = false;
                }
                this.RaisePropertyChanged(nameof(TransportHeaderType));
                this.RaisePropertyChanged(nameof(TransportHost));
                this.RaisePropertyChanged(nameof(TransportPath));
                this.RaisePropertyChanged(nameof(TransportExtraText));
            });

        this.WhenAnyValue(x => x.Cert)
            .Subscribe(_ => UpdateCertSha());

        this.WhenAnyValue(x => x.XdriveProvider)
            .Where(p => p.IsNotEmpty())
            .Subscribe(provider =>
            {
                ApplyXdriveProviderPreset(provider);
            });

        if (profileItem.IndexId.IsNullOrEmpty())
        {
            profileItem.Network = Global.DefaultNetwork;
            profileItem.StreamSecurity = "";
            SelectedSource = profileItem;
        }
        else
        {
            SelectedSource = JsonUtils.DeepCopy(profileItem);
        }

        var muxExtra = SelectedSource?.GetMuxExtra() ?? new();
        MuxEnabled4Ray = muxExtra.Xray?.Enabled ?? false;
        MuxMaxInnerConns4Ray = muxExtra.Xray?.MaxInnerConns ?? _config.Mux4RayUIItem?.MaxInnerConns;
        MuxXudpMaxInnerConns4Ray = muxExtra.Xray?.XudpMaxInnerConns ?? _config.Mux4RayUIItem?.XudpMaxInnerConns;
        MuxXudpProxyUDP4434Ray = muxExtra.Xray?.XudpProxyUDP443 ?? _config.Mux4RayUIItem?.XudpProxyUDP443;
        MuxMaxReuseTimes4Ray = muxExtra.Xray?.MaxReuseTimes ?? _config.Mux4RayUIItem?.MaxReuseTimes;
        MuxXudpMaxReuseTimes4Ray = muxExtra.Xray?.XudpMaxReuseTimes ?? _config.Mux4RayUIItem?.XudpMaxReuseTimes;
        MuxEnabled4Box = muxExtra.SingBox?.Enabled ?? false;
        MuxProtocol4Box = muxExtra.SingBox?.Protocol ?? _config.Mux4SboxUIItem?.Protocol;
        MuxMaxConnections4Box = muxExtra.SingBox?.MaxConnections ?? _config.Mux4SboxUIItem?.MaxConnections;
        MuxMinStreams4Box = muxExtra.SingBox?.MinStreams ?? _config.Mux4SboxUIItem?.MinStreams;
        MuxMaxStreams4Box = muxExtra.SingBox?.MaxStreams ?? _config.Mux4SboxUIItem?.MaxStreams;
        MuxPadding4Box = muxExtra.SingBox?.Padding ?? _config.Mux4SboxUIItem?.Padding ?? false;

        CoreType = SelectedSource?.CoreType?.ToString();
        AllowInsecure = SelectedSource?.GetAllowInsecure() == true;
        Network = SelectedSource?.Network ?? Global.DefaultNetwork;
        Cert = SelectedSource?.Cert ?? string.Empty;
        CertSha = SelectedSource?.CertSha ?? string.Empty;

        var protocolExtra = SelectedSource?.GetProtocolExtra() ?? new();
        Ports = protocolExtra.Ports ?? string.Empty;
        AlterId = int.TryParse(protocolExtra.AlterId, out var result) ? result : 0;
        Flow = protocolExtra.Flow ?? string.Empty;
        SalamanderPass = protocolExtra.SalamanderPass ?? string.Empty;
        UpMbps = protocolExtra.UpMbps;
        DownMbps = protocolExtra.DownMbps;
        HopInterval = protocolExtra.HopInterval ?? string.Empty;
        VmessSecurity = protocolExtra.VmessSecurity?.IsNullOrEmpty() == false ? protocolExtra.VmessSecurity : Global.DefaultSecurity;
        VlessEncryption = protocolExtra.VlessEncryption?.IsNullOrEmpty() == false ? protocolExtra.VlessEncryption : Global.None;
        SsMethod = protocolExtra.SsMethod ?? string.Empty;
        WgPublicKey = protocolExtra.WgPublicKey ?? string.Empty;
        WgPresharedKey = protocolExtra.WgPresharedKey ?? string.Empty;
        WgInterfaceAddress = protocolExtra.WgInterfaceAddress ?? string.Empty;
        WgReserved = protocolExtra.WgReserved ?? string.Empty;
        WgMtu = protocolExtra.WgMtu ?? 1280;
        WgDns = protocolExtra.WgDns ?? string.Empty;
        Uot = protocolExtra.Uot ?? false;
        CongestionControl = protocolExtra.CongestionControl ?? string.Empty;
        InsecureConcurrency = protocolExtra.InsecureConcurrency > 0 ? protocolExtra.InsecureConcurrency : null;
        NaiveQuic = protocolExtra.NaiveQuic ?? false;
        HttpHeadersJson = protocolExtra.HttpHeaders ?? string.Empty;
        Hy2RealmUrl = protocolExtra.Hy2RealmUrl ?? string.Empty;
        GeckoMinPacketSize = protocolExtra.GeckoMinPacketSize.ToInt();
        GeckoMaxPacketSize = protocolExtra.GeckoMaxPacketSize.ToInt();
        MasquePath = protocolExtra.MasquePath ?? string.Empty;
        MasqueHeaders = protocolExtra.MasqueHeaders ?? string.Empty;
        QfastCipher = QfastFmt.NormalizeCipher(protocolExtra.QfastCipher);
        QfastBbrProfile = QfastFmt.NormalizeBbrProfile(protocolExtra.QfastBbrProfile);
        QfastBrutalLossComp = protocolExtra.QfastBrutalLossComp == true;
        QfastFecMode = QfastFmt.NormalizeFecMode(protocolExtra.QfastFecMode);
        QfastFecProfile = QfastFmt.NormalizeFecProfile(protocolExtra.QfastFecProfile);
        QfastFecMaxOverhead = protocolExtra.QfastFecMaxOverhead ?? QfastFmt.DefaultFecMaxOverhead;
        QfastFecDataShards = protocolExtra.QfastFecDataShards ?? QfastFmt.DefaultFecDataShards;
        QfastFecParityShards = protocolExtra.QfastFecParityShards ?? QfastFmt.DefaultFecParityShards;
        QfastFecFlushMs = QfastFmt.NormalizeOptionalRange(protocolExtra.QfastFecFlushMs, 1, 100);
        QfastFecSmallThreshold = QfastFmt.NormalizePositiveRange(protocolExtra.QfastFecSmallThreshold, QfastFmt.DefaultFecSmallThreshold, 64, 600);
        QfastFirstPktDup = protocolExtra.QfastFirstPktDup ?? true;
        QfastMtu = QfastFmt.NormalizeOptionalRange(protocolExtra.QfastMtu, QfastFmt.MinMtu, QfastFmt.MaxMtu);
        QfastReplayWindowSec = Math.Max(0, protocolExtra.QfastReplayWindowSec ?? QfastFmt.DefaultReplayWindowSec);
        QfastKeepAliveSec = Math.Max(0, protocolExtra.QfastKeepAliveSec ?? QfastFmt.DefaultKeepAliveSec);
        QfastIdleTimeoutSec = QfastFmt.NormalizePositiveRange(protocolExtra.QfastIdleTimeoutSec, QfastFmt.DefaultIdleTimeoutSec, 5, 3600);
        QfastUdpIdleTimeoutSec = QfastFmt.NormalizePositiveRange(protocolExtra.QfastUdpIdleTimeoutSec, QfastFmt.DefaultUdpIdleTimeoutSec, 5, 3600);
        QfastStreamWindowMb = QfastFmt.NormalizeOptionalRange(protocolExtra.QfastStreamWindowMb, 8, 256);
        QfastConnWindowMb = QfastFmt.NormalizeConnWindowMb(protocolExtra.QfastConnWindowMb, QfastStreamWindowMb);
        QfastV2Cipher = QfastV2Fmt.NormalizeCipher(protocolExtra.QfastV2Cipher);
        QfastV2Priority = QfastV2Fmt.NormalizePriority(protocolExtra.QfastV2Priority);
        QfastV2BrutalLossComp = protocolExtra.QfastV2BrutalLossComp == true;
        QfastV2FecMode = QfastV2Fmt.NormalizeFecMode(protocolExtra.QfastV2FecMode);
        QfastV2FecMaxOverhead = Math.Clamp(protocolExtra.QfastV2FecMaxOverhead ?? QfastV2Fmt.DefaultFecMaxOverhead, 0, 100);
        QfastV2MaxMtu = QfastV2Fmt.NormalizeMaxMtu(protocolExtra.QfastV2MaxMtu);
        QfastV2ReplayWindowSec = Math.Max(0, protocolExtra.QfastV2ReplayWindowSec ?? QfastV2Fmt.DefaultReplayWindowSec);
        QfastV2KeepAliveSec = Math.Max(0, protocolExtra.QfastV2KeepAliveSec ?? QfastV2Fmt.DefaultKeepAliveSec);
        QfastV2IdleTimeoutSec = QfastV2Fmt.NormalizePositiveRange(protocolExtra.QfastV2IdleTimeoutSec, QfastV2Fmt.DefaultIdleTimeoutSec, 5, 3600);
        QfastV2UdpIdleTimeoutSec = QfastV2Fmt.NormalizePositiveRange(protocolExtra.QfastV2UdpIdleTimeoutSec, QfastV2Fmt.DefaultUdpIdleTimeoutSec, 5, 3600);
        QfastV2StreamWindowMb = QfastV2Fmt.NormalizeOptionalRange(protocolExtra.QfastV2StreamWindowMb, 8, 256);
        QfastV2ConnWindowMb = QfastV2Fmt.NormalizeConnWindowMb(protocolExtra.QfastV2ConnWindowMb, QfastV2StreamWindowMb);
        if (SelectedSource?.ConfigType == EConfigType.QFast)
        {
            CongestionControl = QfastFmt.NormalizeCongestion(CongestionControl);
        }
        else if (SelectedSource?.ConfigType == EConfigType.QFastV2)
        {
            CongestionControl = QfastV2Fmt.NormalizeCongestion(CongestionControl);
        }
        WarpPublicKey = protocolExtra.WarpPublicKey ?? string.Empty;
        WarpPrivateKey = protocolExtra.WarpPrivateKey ?? string.Empty;
        WarpAddress = protocolExtra.WarpAddress ?? string.Empty;

        var transport = SelectedSource?.GetTransportExtra() ?? new();
        RawHeaderType = transport.RawHeaderType ?? Global.None;
        Host = transport.Host ?? string.Empty;
        Path = transport.Path ?? string.Empty;
        XhttpMode = transport.XhttpMode ?? Global.DefaultXhttpMode;
        XhttpExtra = transport.XhttpExtra ?? string.Empty;
        GrpcAuthority = transport.GrpcAuthority ?? string.Empty;
        GrpcServiceName = transport.GrpcServiceName ?? string.Empty;
        GrpcMode = transport.GrpcMode.IsNullOrEmpty() ? Global.GrpcGunMode : transport.GrpcMode;
        KcpHeaderType = transport.KcpHeaderType.IsNullOrEmpty() ? Global.None : transport.KcpHeaderType;
        KcpSeed = transport.KcpSeed ?? string.Empty;
        KcpMtu = transport.KcpMtu;
        XdriveService = transport.XdriveService.IsNullOrEmpty() ? (Global.XdriveServices.FirstOrDefault() ?? "google-drive") : transport.XdriveService;
        XdriveRemoteFolder = transport.XdriveRemoteFolder ?? string.Empty;
        XdriveSecrets = transport.XdriveSecrets ?? string.Empty;
        XdriveS3Endpoint = transport.XdriveS3Endpoint ?? string.Empty;
        XdriveS3Region = transport.XdriveS3Region ?? string.Empty;
        XdriveS3Bucket = transport.XdriveS3Bucket ?? string.Empty;
        XdriveS3PathStyle = transport.XdriveS3PathStyle;
        XdriveExtra = transport.XdriveExtra ?? string.Empty;

        if (transport.XdriveService == "google-drive")
        {
            XdriveProvider = "Google Drive";
        }
        else if (transport.XdriveS3Endpoint?.Contains("r2.cloudflarestorage.com") == true)
        {
            XdriveProvider = "Cloudflare R2";
        }
        else if (transport.XdriveS3Endpoint?.Contains("amazonaws.com") == true)
        {
            XdriveProvider = "AWS S3 (Global)";
        }
        else if (transport.XdriveS3Endpoint?.Contains("yandexcloud.net") == true)
        {
            XdriveProvider = "Yandex Cloud S3";
        }
        else if (transport.XdriveS3Endpoint?.Contains("arvanstorage.ir") == true)
        {
            XdriveProvider = "ArvanCloud S3";
        }
        else if (SelectedSource.Remarks?.Contains("Cloudflare", StringComparison.OrdinalIgnoreCase) == true
                 || (transport.XdriveS3PathStyle == true && transport.XdriveS3Region == "auto"))
        {
            XdriveProvider = "Cloudflare R2";
        }
        else if (transport.XdriveService == "s3" || transport.XdriveS3Endpoint.IsNotEmpty())
        {
            XdriveProvider = "Custom S3";
        }
        else
        {
            XdriveProvider = "Cloudflare R2";
        }
    }

    /// <summary>Last validation/save error message from <see cref="SaveServerAsync"/>.</summary>
    public string LastSaveError { get; private set; } = string.Empty;

    private bool FailSave(string message)
    {
        LastSaveError = message;
        NoticeManager.Instance.Enqueue(message);
        return false;
    }

    private async Task<bool> SaveServerAsync()
    {
        LastSaveError = string.Empty;
        if (SelectedSource.Remarks.IsNullOrEmpty())
        {
            return FailSave(ResUI.PleaseFillRemarks);
        }

        if (SelectedSource.Address.IsNullOrEmpty())
        {
            return FailSave(ResUI.FillServerAddress);
        }
        var port = SelectedSource.Port.ToString();
        if (port.IsNullOrEmpty() || !Utils.IsNumeric(port)
            || SelectedSource.Port <= 0 || SelectedSource.Port >= Global.MaxPort)
        {
            return FailSave(ResUI.FillCorrectServerPort);
        }
        if (SelectedSource.ConfigType == EConfigType.Shadowsocks)
        {
            if (SelectedSource.Password.IsNullOrEmpty())
            {
                return FailSave(ResUI.FillPassword);
            }
            if (SsMethod.IsNullOrEmpty())
            {
                return FailSave(ResUI.PleaseSelectEncryption);
            }
        }
        if (SelectedSource.ConfigType is not EConfigType.SOCKS and not EConfigType.HTTP and not EConfigType.MASQUE)
        {
            var emptyPassword = SelectedSource.ConfigType is EConfigType.QFast or EConfigType.QFastV2
                ? string.IsNullOrEmpty(SelectedSource.Password)
                : SelectedSource.Password.IsNullOrEmpty();
            if (emptyPassword)
            {
                return FailSave(ResUI.FillUUID);
            }
        }
        if (SelectedSource.ConfigType == EConfigType.QFast)
        {
            if (SelectedSource.Port is <= 0 or > 65535)
            {
                return FailSave("QFast 端口需在 1–65535 之间");
            }
            if ((UpMbps ?? 0) < 0 || (UpMbps ?? 0) > 100000 || (DownMbps ?? 0) < 0 || (DownMbps ?? 0) > 100000)
            {
                return FailSave("QFast 上下行速率预算需在 0–100000 Mbps 之间");
            }
            var normFecMode = QfastFmt.NormalizeFecMode(QfastFecMode);
            if (normFecMode == "auto" && QfastFecMaxOverhead is < 0 or > 100)
            {
                return FailSave("FEC 最大冗余上限需在 0–100% 之间（0=按档位自动）");
            }
            if (normFecMode == "fixed")
            {
                if (QfastFecDataShards is < 1 or > 32 || QfastFecParityShards is < 0 or > 32)
                {
                    return FailSave("FEC 固定分片范围：原包 D 需 1–32，校验 P 需 0–32");
                }
                if (QfastFecDataShards + QfastFecParityShards > 48)
                {
                    return FailSave($"FEC 总分片数 D+P = {QfastFecDataShards + QfastFecParityShards} 超过上限 48");
                }
            }
            if (normFecMode != "off")
            {
                if (QfastFecFlushMs != 0 && QfastFecFlushMs is < 1 or > 100)
                {
                    return FailSave("FEC 超时结算间隔需在 1–100 ms 之间（0=动态 RTT 自动 4–12ms）");
                }
                if (QfastFecSmallThreshold != 0 && QfastFecSmallThreshold is < 64 or > 600)
                {
                    return FailSave("FEC 小包分桶阈值需在 64–600 Bytes 之间（0=默认 256）");
                }
            }
            if (QfastMtu != 0 && QfastMtu is < QfastFmt.MinMtu or > QfastFmt.MaxMtu)
            {
                return FailSave($"外层 IP MTU 需在 {QfastFmt.MinMtu}–{QfastFmt.MaxMtu} 之间（0=默认 {QfastFmt.DefaultOuterMtu}，须与服务端严格一致）");
            }
            if (QfastKeepAliveSec < 0 || QfastReplayWindowSec < 0)
            {
                return FailSave("心跳间隔与防重放窗口不能为负数");
            }
            if (QfastIdleTimeoutSec != 0 && QfastIdleTimeoutSec is < 5 or > 3600)
            {
                return FailSave("连接空闲超时需在 5–3600 秒之间（0=默认 30）");
            }
            if (QfastUdpIdleTimeoutSec != 0 && QfastUdpIdleTimeoutSec is < 5 or > 3600)
            {
                return FailSave("UDP 空闲超时需在 5–3600 秒之间（0=默认 60）");
            }
            if (QfastStreamWindowMb != 0 && QfastStreamWindowMb is < 8 or > 256)
            {
                return FailSave("单流接收窗口需在 8–256 MiB 之间（0=自动：12M / 带宽模式 24M）");
            }
            var effSwin = QfastStreamWindowMb >= 8 ? QfastStreamWindowMb : 0;
            if (QfastConnWindowMb != 0 && (QfastConnWindowMb is < 20 or > 512 || (effSwin > 0 && QfastConnWindowMb < effSwin)))
            {
                return FailSave($"连接接收窗口需在 {Math.Max(20, effSwin)}–512 MiB 之间（0=自动，且不小于单流窗口）");
            }
        }
        else if (SelectedSource.ConfigType == EConfigType.QFastV2)
        {
            if (SelectedSource.Port is <= 0 or > 65535)
            {
                return FailSave("QFast V2 端口需在 1–65535 之间");
            }
            if ((UpMbps ?? 0) < 0 || (UpMbps ?? 0) > 100000 || (DownMbps ?? 0) < 0 || (DownMbps ?? 0) > 100000)
            {
                return FailSave("QFast V2 上下行速率预算需在 0–100000 Mbps 之间");
            }
            var normFecMode = QfastV2Fmt.NormalizeFecMode(QfastV2FecMode);
            if (normFecMode == "auto" && QfastV2FecMaxOverhead is < 0 or > 100)
            {
                return FailSave("FEC 最大冗余上限需在 0–100% 之间（0=按模式自动）");
            }
            if (QfastV2MaxMtu != 0 && QfastV2MaxMtu is < QfastV2Fmt.MinMaxMtu or > QfastV2Fmt.MaxMaxMtu)
            {
                return FailSave($"最大 QUIC 载荷 MTU (maxMTU) 需在 {QfastV2Fmt.MinMaxMtu}–{QfastV2Fmt.MaxMaxMtu} 之间（0=默认 {QfastV2Fmt.DefaultMaxMtuValue}）");
            }
            if (QfastV2KeepAliveSec < 0 || QfastV2ReplayWindowSec < 0)
            {
                return FailSave("心跳间隔与防重放窗口不能为负数");
            }
            if (QfastV2IdleTimeoutSec != 0 && QfastV2IdleTimeoutSec is < 5 or > 3600)
            {
                return FailSave("连接空闲超时需在 5–3600 秒之间（0=默认 30）");
            }
            if (QfastV2UdpIdleTimeoutSec != 0 && QfastV2UdpIdleTimeoutSec is < 5 or > 3600)
            {
                return FailSave("UDP 空闲超时需在 5–3600 秒之间（0=默认 60）");
            }
            if (QfastV2StreamWindowMb != 0 && QfastV2StreamWindowMb is < 8 or > 256)
            {
                return FailSave("单流接收窗口需在 8–256 MiB 之间（0=动态 BDP 自动 8→64 MiB）");
            }
            var effSwin = QfastV2StreamWindowMb >= 8 ? QfastV2StreamWindowMb : 0;
            if (QfastV2ConnWindowMb != 0 && (QfastV2ConnWindowMb is < 20 or > 512 || (effSwin > 0 && QfastV2ConnWindowMb < effSwin)))
            {
                return FailSave($"连接接收窗口需在 {Math.Max(20, effSwin)}–512 MiB 之间（0=自动，且不小于单流窗口）");
            }
        }
        HyRealm? realm = null;
        if (!Hy2RealmUrl.IsNullOrEmpty())
        {
            var realmResult = HyRealm.TryParse(Hy2RealmUrl, out realm);
            if (!realmResult)
            {
                return FailSave(ResUI.InvalidHy2RealmUrl);
            }
        }
        if (HttpHeadersJson.IsNotEmpty() && JsonUtils.ParseJson(HttpHeadersJson) == null)
        {
            return FailSave(ResUI.InvalidHttpOutboundHeaders);
        }

        SelectedSource.CoreType = CoreType.IsNullOrEmpty() ? null : Enum.Parse<ECoreType>(CoreType);
        SelectedSource.AllowInsecure = AllowInsecure ? Global.StringTrue : Global.StringFalse;
        SelectedSource.Cert = Cert.IsNullOrEmpty() ? string.Empty : Cert;
        SelectedSource.CertSha = CertSha.IsNullOrEmpty() ? string.Empty : CertSha;
        if (SelectedSource.ConfigType == EConfigType.QFast)
        {
            SelectedSource.Network = "qfast";
        }
        else if (SelectedSource.ConfigType == EConfigType.QFastV2)
        {
            SelectedSource.Network = QfastV2Fmt.ProtocolName;
        }
        else
        {
            if (!Global.Networks.Contains(Network))
            {
                Network = Global.DefaultNetwork;
            }
            SelectedSource.Network = Network;
        }

        SelectedSource.SetProtocolExtra(SelectedSource.GetProtocolExtra() with
        {
            Ports = Ports.NullIfEmpty(),
            AlterId = AlterId > 0 ? AlterId.ToString() : null,
            Flow = Flow.NullIfEmpty(),
            SalamanderPass = SalamanderPass.NullIfEmpty(),
            UpMbps = UpMbps,
            DownMbps = DownMbps,
            HopInterval = HopInterval.NullIfEmpty(),
            VmessSecurity = VmessSecurity.NullIfEmpty(),
            VlessEncryption = VlessEncryption.NullIfEmpty(),
            SsMethod = SsMethod.NullIfEmpty(),
            HttpHeaders = SelectedSource.ConfigType == EConfigType.HTTP ? HttpHeadersJson.NullIfEmpty() : null,
            WgPublicKey = WgPublicKey.NullIfEmpty(),
            WgPresharedKey = WgPresharedKey.NullIfEmpty(),
            WgInterfaceAddress = WgInterfaceAddress.NullIfEmpty(),
            WgReserved = WgReserved.NullIfEmpty(),
            WgMtu = WgMtu >= 576 ? WgMtu : null,
            WgDns = WgDns.NullIfEmpty(),
            Uot = Uot ? true : null,
            CongestionControl = SelectedSource.ConfigType switch
            {
                EConfigType.QFast => QfastFmt.NormalizeCongestion(CongestionControl),
                EConfigType.QFastV2 => QfastV2Fmt.NormalizeCongestion(CongestionControl),
                _ => CongestionControl.NullIfEmpty(),
            },
            InsecureConcurrency = InsecureConcurrency > 0 ? InsecureConcurrency : null,
            NaiveQuic = NaiveQuic ? true : null,
            Hy2RealmUrl = realm?.ToUri().NullIfEmpty(),
            GeckoMinPacketSize = GeckoMinPacketSize > 0 ? GeckoMinPacketSize.ToString() : null,
            GeckoMaxPacketSize = GeckoMaxPacketSize > 0 ? GeckoMaxPacketSize.ToString() : null,
            MasquePath = MasquePath.NullIfEmpty(),
            MasqueHeaders = MasqueHeaders.NullIfEmpty(),
            QfastCipher = SelectedSource.ConfigType == EConfigType.QFast ? QfastFmt.NormalizeCipher(QfastCipher) : null,
            QfastBbrProfile = SelectedSource.ConfigType == EConfigType.QFast ? QfastFmt.NormalizeBbrProfile(QfastBbrProfile) : null,
            QfastBrutalLossComp = SelectedSource.ConfigType == EConfigType.QFast ? QfastBrutalLossComp : null,
            QfastFecMode = SelectedSource.ConfigType == EConfigType.QFast ? QfastFmt.NormalizeFecMode(QfastFecMode) : null,
            QfastFecProfile = SelectedSource.ConfigType == EConfigType.QFast ? QfastFmt.NormalizeFecProfile(QfastFecProfile) : null,
            QfastFecMaxOverhead = SelectedSource.ConfigType == EConfigType.QFast ? QfastFecMaxOverhead : null,
            QfastFecDataShards = SelectedSource.ConfigType == EConfigType.QFast ? QfastFecDataShards : null,
            QfastFecParityShards = SelectedSource.ConfigType == EConfigType.QFast ? QfastFecParityShards : null,
            QfastFecFlushMs = SelectedSource.ConfigType == EConfigType.QFast ? QfastFecFlushMs : null,
            QfastFecSmallThreshold = SelectedSource.ConfigType == EConfigType.QFast ? QfastFecSmallThreshold : null,
            QfastFirstPktDup = SelectedSource.ConfigType == EConfigType.QFast ? QfastFirstPktDup : null,
            QfastMtu = SelectedSource.ConfigType == EConfigType.QFast ? QfastMtu : null,
            QfastReplayWindowSec = SelectedSource.ConfigType == EConfigType.QFast ? QfastReplayWindowSec : null,
            QfastKeepAliveSec = SelectedSource.ConfigType == EConfigType.QFast ? QfastKeepAliveSec : null,
            QfastIdleTimeoutSec = SelectedSource.ConfigType == EConfigType.QFast ? QfastIdleTimeoutSec : null,
            QfastUdpIdleTimeoutSec = SelectedSource.ConfigType == EConfigType.QFast ? QfastUdpIdleTimeoutSec : null,
            QfastStreamWindowMb = SelectedSource.ConfigType == EConfigType.QFast ? QfastStreamWindowMb : null,
            QfastConnWindowMb = SelectedSource.ConfigType == EConfigType.QFast ? QfastConnWindowMb : null,
            QfastV2Cipher = SelectedSource.ConfigType == EConfigType.QFastV2 ? QfastV2Fmt.NormalizeCipher(QfastV2Cipher) : null,
            QfastV2Priority = SelectedSource.ConfigType == EConfigType.QFastV2 ? QfastV2Fmt.NormalizePriority(QfastV2Priority) : null,
            QfastV2BrutalLossComp = SelectedSource.ConfigType == EConfigType.QFastV2 ? QfastV2BrutalLossComp : null,
            QfastV2FecMode = SelectedSource.ConfigType == EConfigType.QFastV2 ? QfastV2Fmt.NormalizeFecMode(QfastV2FecMode) : null,
            QfastV2FecMaxOverhead = SelectedSource.ConfigType == EConfigType.QFastV2 ? QfastV2FecMaxOverhead : null,
            QfastV2MaxMtu = SelectedSource.ConfigType == EConfigType.QFastV2 ? QfastV2MaxMtu : null,
            QfastV2ReplayWindowSec = SelectedSource.ConfigType == EConfigType.QFastV2 ? QfastV2ReplayWindowSec : null,
            QfastV2KeepAliveSec = SelectedSource.ConfigType == EConfigType.QFastV2 ? QfastV2KeepAliveSec : null,
            QfastV2IdleTimeoutSec = SelectedSource.ConfigType == EConfigType.QFastV2 ? QfastV2IdleTimeoutSec : null,
            QfastV2UdpIdleTimeoutSec = SelectedSource.ConfigType == EConfigType.QFastV2 ? QfastV2UdpIdleTimeoutSec : null,
            QfastV2StreamWindowMb = SelectedSource.ConfigType == EConfigType.QFastV2 ? QfastV2StreamWindowMb : null,
            QfastV2ConnWindowMb = SelectedSource.ConfigType == EConfigType.QFastV2 ? QfastV2ConnWindowMb : null,
            WarpPublicKey = WarpPublicKey.NullIfEmpty(),
            WarpPrivateKey = WarpPrivateKey.NullIfEmpty(),
            WarpAddress = WarpAddress.NullIfEmpty(),
        });
        SelectedSource.SetTransportExtra(new TransportExtraItem
        {
            RawHeaderType = RawHeaderType.NullIfEmpty(),
            Host = Host.NullIfEmpty(),
            Path = Path.NullIfEmpty(),
            XhttpMode = XhttpMode.NullIfEmpty(),
            XhttpExtra = XhttpExtra.NullIfEmpty(),
            GrpcAuthority = GrpcAuthority.NullIfEmpty(),
            GrpcServiceName = GrpcServiceName.NullIfEmpty(),
            GrpcMode = GrpcMode.NullIfEmpty(),
            KcpHeaderType = KcpHeaderType.NullIfEmpty(),
            KcpSeed = KcpSeed.NullIfEmpty(),
            KcpMtu = KcpMtu > 0 ? KcpMtu : null,
            XdriveService = XdriveService.NullIfEmpty(),
            XdriveRemoteFolder = XdriveRemoteFolder.NullIfEmpty(),
            XdriveSecrets = XdriveSecrets.NullIfEmpty(),
            XdriveS3Endpoint = XdriveS3Endpoint.NullIfEmpty(),
            XdriveS3Region = XdriveS3Region.NullIfEmpty(),
            XdriveS3Bucket = XdriveS3Bucket.NullIfEmpty(),
            XdriveS3PathStyle = XdriveS3PathStyle,
            XdriveExtra = XdriveExtra.NullIfEmpty()
        });
        SelectedSource.SetMuxExtra(new()
        {
            Xray = new()
            {
                Enabled = MuxEnabled4Ray,
                MaxInnerConns = MuxMaxInnerConns4Ray,
                XudpMaxInnerConns = MuxXudpMaxInnerConns4Ray,
                XudpProxyUDP443 = MuxXudpProxyUDP4434Ray.NullIfEmpty(),
                MaxReuseTimes = MuxMaxReuseTimes4Ray,
                XudpMaxReuseTimes = MuxXudpMaxReuseTimes4Ray,
            },
            SingBox = new()
            {
                Enabled = MuxEnabled4Box,
                Protocol = MuxProtocol4Box.NullIfEmpty(),
                MaxConnections = MuxMaxConnections4Box,
                MinStreams = MuxMinStreams4Box,
                MaxStreams = MuxMaxStreams4Box,
                Padding = MuxPadding4Box,
            }
        });

        if (await ConfigDbHandler.AddServer(SelectedSource) == 0)
        {
            NoticeManager.Instance.Enqueue(ResUI.OperationSuccess);
            RequestClose?.Invoke(this, EventArgs.Empty);
            return true;
        }

        return FailSave(ResUI.OperationFailed);
    }

    private void UpdateCertTip(string? errorMessage = null)
    {
        CertTip = errorMessage.IsNullOrEmpty()
            ? ((Cert.IsNullOrEmpty() && CertSha.IsNullOrEmpty()) ? ResUI.CertNotSet : ResUI.CertSet)
            : errorMessage;
    }

    private void ApplyXdriveProviderPreset(string provider)
    {
        switch (provider)
        {
            case "Cloudflare R2":
                XdriveService = "s3";
                if (XdriveS3Region.IsNullOrEmpty())
                {
                    XdriveS3Region = "auto";
                }

                XdriveS3PathStyle = true;
                break;

            case "Google Drive":
                XdriveService = "google-drive";
                SelectedSource.StreamSecurity = Global.StreamSecurity;
                if (SelectedSource.Sni.IsNullOrEmpty())
                {
                    SelectedSource.Sni = "www.google.com";
                }

                if (SelectedSource.Alpn.IsNullOrEmpty())
                {
                    SelectedSource.Alpn = "h2";
                }

                if (SelectedSource.Address.IsNullOrEmpty())
                {
                    SelectedSource.Address = "www.google.com";
                }

                if (SelectedSource.Port <= 0)
                {
                    SelectedSource.Port = 443;
                }

                break;

            case "AWS S3 (Global)":
                XdriveService = "s3";
                if (XdriveS3Region.IsNullOrEmpty())
                {
                    XdriveS3Region = "ap-northeast-1";
                }

                XdriveS3PathStyle = false;
                break;

            case "Yandex Cloud S3":
                XdriveService = "s3";
                if (XdriveS3Region.IsNullOrEmpty())
                {
                    XdriveS3Region = "ru-central1";
                }

                XdriveS3PathStyle = true;
                break;

            case "ArvanCloud S3":
                XdriveService = "s3";
                if (XdriveS3Region.IsNullOrEmpty())
                {
                    XdriveS3Region = "ir-tbz-sh1";
                }

                XdriveS3PathStyle = true;
                break;

            case "Custom S3":
                XdriveService = "s3";
                break;
        }
    }

    private void UpdateCertSha()
    {
        if (Cert.IsNullOrEmpty())
        {
            return;
        }

        var certList = CertPemManager.ParsePemChain(Cert);
        if (certList.Count == 0)
        {
            return;
        }

        List<string> shaList = [];
        foreach (var cert in certList)
        {
            var sha = CertPemManager.GetCertSha256Thumbprint(cert);
            if (sha.IsNullOrEmpty())
            {
                return;
            }
            shaList.Add(sha);
        }
        CertSha = string.Join(',', shaList);
    }

    private async Task FetchCert()
    {
        if (SelectedSource.StreamSecurity != Global.StreamSecurity)
        {
            return;
        }
        var domain = SelectedSource.Address;
        var serverName = SelectedSource.Sni;
        if (serverName.IsNullOrEmpty())
        {
            serverName = GetCurrentTransportHost();
        }
        if (serverName.IsNullOrEmpty())
        {
            serverName = SelectedSource.Address;
        }
        if (SelectedSource.Port > 0)
        {
            domain += $":{SelectedSource.Port}";
        }

        (Cert, var certError) = await CertPemManager.Instance.GetCertPemAsync(domain, serverName,
            verifyPeerCertByName: Utils.String2List(SelectedSource.VerifyPeerCertByName));
        UpdateCertTip(certError);
    }

    private async Task FetchCertChain()
    {
        if (SelectedSource.StreamSecurity != Global.StreamSecurity)
        {
            return;
        }
        var domain = SelectedSource.Address;
        var serverName = SelectedSource.Sni;
        if (serverName.IsNullOrEmpty())
        {
            serverName = GetCurrentTransportHost();
        }
        if (serverName.IsNullOrEmpty())
        {
            serverName = SelectedSource.Address;
        }
        if (SelectedSource.Port > 0)
        {
            domain += $":{SelectedSource.Port}";
        }

        var (certs, certError) = await CertPemManager.Instance.GetCertChainPemAsync(domain, serverName,
            verifyPeerCertByName: Utils.String2List(SelectedSource.VerifyPeerCertByName));
        Cert = CertPemManager.ConcatenatePemChain(certs);
        UpdateCertTip(certError);
    }


    private string GetCurrentTransportHost()
    {
        return SelectedSource.GetNetwork() switch
        {
            nameof(ETransport.raw) => Host,
            nameof(ETransport.ws) => Host,
            nameof(ETransport.httpupgrade) => Host,
            nameof(ETransport.xhttp) => Host,
            nameof(ETransport.grpc) => GrpcAuthority,
            nameof(ETransport.xdrive) => XdriveS3Endpoint,
            _ => string.Empty,
        };
    }
}
