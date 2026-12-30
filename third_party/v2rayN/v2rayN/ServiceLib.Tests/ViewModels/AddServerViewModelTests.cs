using ReactiveUI.Builder;
using ServiceLib.Tests.CoreConfig;
using ServiceLib.ViewModels;

namespace ServiceLib.Tests.ViewModels;

[NotInParallel]
public class AddServerViewModelTests
{
    static AddServerViewModelTests()
    {
        RxAppBuilder.CreateReactiveUIBuilder().WithCoreServices().BuildApp();
    }

    [Test]
    public async Task AddServerViewModel_ShouldBindXdrivePropertiesFromTransportExtra()
    {
        CoreConfigTestFactory.BindAppManagerConfig(CoreConfigTestFactory.CreateConfig());

        var profile = new ProfileItem
        {
            IndexId = "test-node",
            ConfigType = EConfigType.VLESS,
            Address = "example.com",
            Port = 443,
            Network = nameof(ETransport.xdrive),
        };
        profile.SetTransportExtra(new TransportExtraItem
        {
            XdriveService = "s3",
            XdriveRemoteFolder = "/remote/path",
            XdriveSecrets = "sec1,sec2",
            XdriveS3Endpoint = "s3.example.com",
            XdriveS3Region = "us-west-2",
            XdriveS3Bucket = "my-bucket",
            XdriveS3PathStyle = true,
            XdriveExtra = "{\"concurrency\":4}",
        });

        var vm = new AddServerViewModel(profile);

        await vm.XdriveService.Should().BeEqualTo("s3");
        await vm.XdriveRemoteFolder.Should().BeEqualTo("/remote/path");
        await vm.XdriveSecrets.Should().BeEqualTo("sec1,sec2");
        await vm.XdriveS3Endpoint.Should().BeEqualTo("s3.example.com");
        await vm.XdriveS3Region.Should().BeEqualTo("us-west-2");
        await vm.XdriveS3Bucket.Should().BeEqualTo("my-bucket");
        await vm.XdriveS3PathStyle.Should().BeEqualTo(true);
        await vm.XdriveExtra.Should().BeEqualTo("{\"concurrency\":4}");
    }

    [Test]
    public async Task AddServerViewModel_TransportFriendlyProperties_ShouldAdaptToXdrive()
    {
        CoreConfigTestFactory.BindAppManagerConfig(CoreConfigTestFactory.CreateConfig());

        var profile = new ProfileItem
        {
            IndexId = "test-node",
            ConfigType = EConfigType.VLESS,
            Address = "example.com",
            Port = 443,
            Network = nameof(ETransport.xdrive),
        };
        profile.SetTransportExtra(new TransportExtraItem
        {
            XdriveService = "s3",
            XdriveRemoteFolder = "/folder",
            XdriveS3Endpoint = "s3.custom.endpoint",
            XdriveExtra = "{\"segmentBytes\":1024}",
        });

        var vm = new AddServerViewModel(profile);

        // Getters
        await vm.TransportHeaderType.Should().BeEqualTo("s3");
        await vm.TransportHost.Should().BeEqualTo("s3.custom.endpoint");
        await vm.TransportPath.Should().BeEqualTo("/folder");
        await vm.TransportExtraText.Should().BeEqualTo("{\"segmentBytes\":1024}");

        // Setters
        vm.TransportHeaderType = "google-drive";
        await vm.XdriveService.Should().BeEqualTo("google-drive");
        await vm.TransportHeaderType.Should().BeEqualTo("google-drive");

        vm.TransportHost = "s3.new.endpoint";
        await vm.XdriveS3Endpoint.Should().BeEqualTo("s3.new.endpoint");
        await vm.TransportHost.Should().BeEqualTo("s3.new.endpoint");

        vm.TransportPath = "/new/folder";
        await vm.XdriveRemoteFolder.Should().BeEqualTo("/new/folder");
        await vm.TransportPath.Should().BeEqualTo("/new/folder");

        vm.TransportExtraText = "{\"flushIntervalMs\":500}";
        await vm.XdriveExtra.Should().BeEqualTo("{\"flushIntervalMs\":500}");
        await vm.TransportExtraText.Should().BeEqualTo("{\"flushIntervalMs\":500}");
    }

    [Test]
    public async Task AddServerViewModel_SaveServerAsync_ShouldPersistXdriveFields()
    {
        CoreConfigTestFactory.BindAppManagerConfig(CoreConfigTestFactory.CreateConfig());

        var profile = new ProfileItem
        {
            IndexId = "test-node",
            Remarks = "test remarks",
            ConfigType = EConfigType.VLESS,
            Address = "example.com",
            Port = 443,
            Password = Guid.NewGuid().ToString(),
            Network = nameof(ETransport.xdrive),
        };

        var vm = new AddServerViewModel(profile);
        vm.XdriveService = "s3";
        vm.XdriveRemoteFolder = "/backup";
        vm.XdriveSecrets = "key,secret";
        vm.XdriveS3Endpoint = "s3.amazonaws.com";
        vm.XdriveS3Region = "eu-central-1";
        vm.XdriveS3Bucket = "bucket-1";
        vm.XdriveS3PathStyle = false;
        vm.XdriveExtra = "{\"concurrency\":8}";

        var saveMethod = typeof(AddServerViewModel).GetMethod("SaveServerAsync", BindingFlags.Instance | BindingFlags.NonPublic)!;
        await (Task)saveMethod.Invoke(vm, null)!;

        var extra = vm.SelectedSource.GetTransportExtra();
        await extra.XdriveService.Should().BeEqualTo("s3");
        await extra.XdriveRemoteFolder.Should().BeEqualTo("/backup");
        await extra.XdriveSecrets.Should().BeEqualTo("key,secret");
        await extra.XdriveS3Endpoint.Should().BeEqualTo("s3.amazonaws.com");
        await extra.XdriveS3Region.Should().BeEqualTo("eu-central-1");
        await extra.XdriveS3Bucket.Should().BeEqualTo("bucket-1");
        await extra.XdriveS3PathStyle.Should().BeEqualTo(false);
        await extra.XdriveExtra.Should().BeEqualTo("{\"concurrency\":8}");
    }

    [Test]
    public async Task AddServerViewModel_ShouldDisableAutoMux_WhenSwitchingAwayFromXdrive()
    {
        CoreConfigTestFactory.BindAppManagerConfig(CoreConfigTestFactory.CreateConfig());

        var profile = new ProfileItem
        {
            IndexId = "test-node",
            ConfigType = EConfigType.VLESS,
            Address = "example.com",
            Port = 443,
            Network = nameof(ETransport.xdrive),
        };

        var vm = new AddServerViewModel(profile);
        await vm.MuxEnabled4Ray.Should().BeTrue();

        vm.Network = nameof(ETransport.raw);

        await vm.MuxEnabled4Ray.Should().BeFalse();
    }

    [Test]
    public async Task AddServerViewModel_ShouldKeepManualMux_WhenSwitchingNonXdriveTransports()
    {
        CoreConfigTestFactory.BindAppManagerConfig(CoreConfigTestFactory.CreateConfig());

        var profile = new ProfileItem
        {
            IndexId = "test-node",
            ConfigType = EConfigType.VLESS,
            Address = "example.com",
            Port = 443,
            Network = nameof(ETransport.raw),
        };
        profile.SetMuxExtra(new MuxExtraItem { Xray = new() { Enabled = true } });

        var vm = new AddServerViewModel(profile);
        await vm.MuxEnabled4Ray.Should().BeTrue();

        vm.Network = nameof(ETransport.ws);

        await vm.MuxEnabled4Ray.Should().BeTrue();
    }

    [Test]
    public async Task AddServerViewModel_QFastV2_ShouldBindValidateAndPersistFieldsWithoutTouchingV1()
    {
        CoreConfigTestFactory.BindAppManagerConfig(CoreConfigTestFactory.CreateConfig());

        var profile = new ProfileItem
        {
            IndexId = "test-qfastv2",
            Remarks = "qfastv2-node",
            ConfigType = EConfigType.QFastV2,
            CoreType = ECoreType.Xray,
            Address = "qfastv2.example.com",
            Port = 8443,
            Password = "my-v2-psk",
            Network = "qfastv2",
        };
        profile.SetProtocolExtra(new ProtocolExtraItem
        {
            QfastV2Cipher = "aes-256-gcm",
            QfastV2Priority = "bandwidth",
            CongestionControl = "brutal",
            UpMbps = 60,
            DownMbps = 300,
            QfastV2BrutalLossComp = true,
            QfastV2FecMode = "auto",
            QfastV2FecMaxOverhead = 25,
            QfastV2MaxMtu = 1360,
            QfastV2ReplayWindowSec = 0,
            QfastV2KeepAliveSec = 0,
            QfastV2IdleTimeoutSec = 90,
            QfastV2UdpIdleTimeoutSec = 120,
            QfastV2StreamWindowMb = 32,
            QfastV2ConnWindowMb = 64,
        });

        var vm = new AddServerViewModel(profile);
        await vm.QfastV2Cipher.Should().BeEqualTo("aes-256-gcm");
        await vm.QfastV2Priority.Should().BeEqualTo("bandwidth");
        await vm.CongestionControl.Should().BeEqualTo("brutal");
        await vm.QfastV2BrutalLossComp.Should().BeEqualTo(true);
        await vm.QfastV2FecMode.Should().BeEqualTo("auto");
        await vm.QfastV2FecMaxOverhead.Should().BeEqualTo(25);
        await vm.QfastV2MaxMtu.Should().BeEqualTo(1360);
        await vm.QfastV2ReplayWindowSec.Should().BeEqualTo(0);
        await vm.QfastV2KeepAliveSec.Should().BeEqualTo(0);

        var saveMethod = typeof(AddServerViewModel).GetMethod("SaveServerAsync", BindingFlags.Instance | BindingFlags.NonPublic)!;

        // Invalid maxMTU (<1200 or >1452) must fail validation.
        vm.QfastV2MaxMtu = 1199;
        var invalidLow = await (Task<bool>)saveMethod.Invoke(vm, null)!;
        await invalidLow.Should().BeFalse();
        await vm.LastSaveError.Contains("maxMTU").Should().BeTrue();

        vm.QfastV2MaxMtu = 1453;
        var invalidHigh = await (Task<bool>)saveMethod.Invoke(vm, null)!;
        await invalidHigh.Should().BeFalse();
        await vm.LastSaveError.Contains("maxMTU").Should().BeTrue();

        // Valid maxMTU persists cleanly with network="qfastv2" and zero V1 fields populated.
        vm.QfastV2MaxMtu = 1400;
        var ok = await (Task<bool>)saveMethod.Invoke(vm, null)!;
        await ok.Should().BeTrue();
        await vm.SelectedSource.ConfigType.Should().BeEqualTo(EConfigType.QFastV2);
        await vm.SelectedSource.Network.Should().BeEqualTo("qfastv2");

        var savedExtra = vm.SelectedSource.GetProtocolExtra();
        await savedExtra.QfastV2Cipher.Should().BeEqualTo("aes-256-gcm");
        await savedExtra.QfastV2Priority.Should().BeEqualTo("bandwidth");
        await savedExtra.CongestionControl.Should().BeEqualTo("brutal");
        await savedExtra.QfastV2BrutalLossComp.Should().BeEqualTo(true);
        await savedExtra.QfastV2FecMode.Should().BeEqualTo("auto");
        await savedExtra.QfastV2FecMaxOverhead.Should().BeEqualTo(25);
        await savedExtra.QfastV2MaxMtu.Should().BeEqualTo(1400);
        await savedExtra.QfastV2ReplayWindowSec.Should().BeEqualTo(0);
        await savedExtra.QfastV2KeepAliveSec.Should().BeEqualTo(0);
        await savedExtra.QfastCipher.Should().BeNull();
        await savedExtra.QfastMtu.Should().BeNull();
    }

    [Test]
    public async Task AddServerViewModel_QFastV1_ShouldRemainIntactAlongsideV2()
    {
        CoreConfigTestFactory.BindAppManagerConfig(CoreConfigTestFactory.CreateConfig());

        var profile = new ProfileItem
        {
            IndexId = "test-qfast-v1",
            Remarks = "qfast-v1-node",
            ConfigType = EConfigType.QFast,
            CoreType = ECoreType.Xray,
            Address = "qfast.example.com",
            Port = 8443,
            Password = "my-v1-psk",
            Network = "qfast",
        };
        profile.SetProtocolExtra(new ProtocolExtraItem
        {
            QfastCipher = "aes-128-gcm",
            CongestionControl = "bbr",
            QfastBbrProfile = "conservative",
            QfastFecMode = "fixed",
            QfastFecDataShards = 8,
            QfastFecParityShards = 2,
            QfastMtu = 1280,
        });

        var vm = new AddServerViewModel(profile);
        await vm.QfastCipher.Should().BeEqualTo("aes-128-gcm");
        await vm.CongestionControl.Should().BeEqualTo("bbr");
        await vm.QfastBbrProfile.Should().BeEqualTo("conservative");
        await vm.QfastFecMode.Should().BeEqualTo("fixed");
        await vm.QfastMtu.Should().BeEqualTo(1280);

        var saveMethod = typeof(AddServerViewModel).GetMethod("SaveServerAsync", BindingFlags.Instance | BindingFlags.NonPublic)!;
        var ok = await (Task<bool>)saveMethod.Invoke(vm, null)!;
        await ok.Should().BeTrue();
        await vm.SelectedSource.ConfigType.Should().BeEqualTo(EConfigType.QFast);
        await vm.SelectedSource.Network.Should().BeEqualTo("qfast");

        var savedExtra = vm.SelectedSource.GetProtocolExtra();
        await savedExtra.QfastCipher.Should().BeEqualTo("aes-128-gcm");
        await savedExtra.QfastBbrProfile.Should().BeEqualTo("conservative");
        await savedExtra.QfastFecMode.Should().BeEqualTo("fixed");
        await savedExtra.QfastMtu.Should().BeEqualTo(1280);
        await savedExtra.QfastV2Cipher.Should().BeNull();
        await savedExtra.QfastV2MaxMtu.Should().BeNull();
    }
}
