namespace ServiceLib.Tests.Manager;

public class CoreInfoManagerTests
{
    [Test]
    public async Task DesktopUpdateMetadataDoesNotOfferManualOnlyLinuxArchitectures()
    {
        var app = new CoreInfoManager().GetCoreInfo(ECoreType.v2rayN)!;

        await app.GetLinuxDownloadUrl(Architecture.RiscV64).Should().BeNull();
        await app.GetLinuxDownloadUrl(Architecture.LoongArch64).Should().BeNull();
        await app.GetLinuxDownloadUrl(Architecture.X64).Should().BeNull();
        await app.GetLinuxDownloadUrl(Architecture.Arm64).Should().BeNull();
    }

    [Test]
    public async Task DesktopUpdateMetadataOffersTheExactWindowsArchive()
    {
        var app = new CoreInfoManager().GetCoreInfo(ECoreType.v2rayN)!;

        await app.DownloadUrlWin64.Should().BeEqualTo("https://github.com/dwn64/xray-qfast/releases/download/{0}/xray-qfast-win-x64.zip");
    }

    [Test]
    [Arguments(Architecture.X64, "xray-qfast-linux-amd64")]
    [Arguments(Architecture.Arm64, "xray-qfast-linux-arm64")]
    public async Task XrayUpdateMetadataOffersTheExactLinuxBinary(Architecture architecture, string asset)
    {
        var xray = new CoreInfoManager().GetCoreInfo(ECoreType.Xray)!;

        await xray.GetLinuxDownloadUrl(architecture).Should().BeEqualTo($"https://github.com/dwn64/xray-qfast/releases/download/{{0}}/{asset}");
    }

    [Test]
    [Arguments(ECoreType.mihomo, "mihomo-linux-riscv64-{0}.gz", "mihomo-linux-loong64-abi2-{0}.gz")]
    [Arguments(ECoreType.sing_box, "sing-box-{1}-linux-riscv64.tar.gz", "sing-box-{1}-linux-loong64.tar.gz")]
    public async Task CoreUpdateMetadataStillOffersLinuxArchitecturePackages(
        ECoreType type, string riscv64Asset, string loong64Asset)
    {
        var core = new CoreInfoManager().GetCoreInfo(type)!;

        await core.GetLinuxDownloadUrl(Architecture.RiscV64)!.Split('/')[^1].Should().BeEqualTo(riscv64Asset);
        await core.GetLinuxDownloadUrl(Architecture.LoongArch64)!.Split('/')[^1].Should().BeEqualTo(loong64Asset);
    }
}
