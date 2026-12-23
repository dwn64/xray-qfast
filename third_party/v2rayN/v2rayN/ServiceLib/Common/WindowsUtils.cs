using CliWrap;
using CliWrap.Exceptions;
using Microsoft.Win32;

namespace ServiceLib.Common;

[SupportedOSPlatform("windows")]
internal static class WindowsUtils
{
    private static readonly string _tag = "WindowsUtils";

    public static string? RegReadValue(string path, string name, string def)
    {
        RegistryKey? regKey = null;
        try
        {
            regKey = Registry.CurrentUser.OpenSubKey(path, false);
            var value = regKey?.GetValue(name) as string;
            return value.IsNullOrEmpty() ? def : value;
        }
        catch (Exception ex)
        {
            Logging.SaveLog(_tag, ex);
        }
        finally
        {
            regKey?.Close();
        }
        return def;
    }

    public static void RegWriteValue(string path, string name, object value)
    {
        RegistryKey? regKey = null;
        try
        {
            regKey = Registry.CurrentUser.CreateSubKey(path);
            if (value.ToString().IsNullOrEmpty())
            {
                regKey?.DeleteValue(name, false);
            }
            else
            {
                regKey?.SetValue(name, value);
            }
        }
        catch (Exception ex)
        {
            Logging.SaveLog(_tag, ex);
        }
        finally
        {
            regKey?.Close();
        }
    }

    public static Task RemoveTunDevice(params string[] tunNames) =>
        RemoveTunDevice(false, tunNames);

    public static async Task RemoveTunDevice(bool force, params string[] tunNames)
    {
        var targets = tunNames is { Length: > 0 }
            ? tunNames
            : ["wintunsingbox_tun", "xray_tun"];

        HashSet<string>? activeInterfaces = null;
        if (!force)
        {
            try
            {
                activeInterfaces = NetworkInterface.GetAllNetworkInterfaces()
                    .SelectMany(ni => new[] { ni.Name, ni.Description })
                    .Where(s => !string.IsNullOrWhiteSpace(s))
                    .ToHashSet(StringComparer.OrdinalIgnoreCase);
            }
            catch (Exception ex)
            {
                Logging.SaveLog(_tag, ex);
            }
        }

        var tasks = new List<Task>();
        foreach (var tunName in targets)
        {
            // When not forced, skip spawning pnputil.exe if no matching adapter is currently active.
            if (!force
                && activeInterfaces != null
                && !activeInterfaces.Contains(tunName)
                && !activeInterfaces.Any(n => n.Contains(tunName, StringComparison.OrdinalIgnoreCase)))
            {
                continue;
            }

            tasks.Add(RemoveSingleTunDeviceAsync(tunName));
        }

        if (tasks.Count > 0)
        {
            await Task.WhenAll(tasks);
        }
    }

    private static async Task RemoveSingleTunDeviceAsync(string tunName)
    {
        const int errorNoSuchDevInst = unchecked((int)0xE000020B); // SetupAPI ERROR_NO_SUCH_DEVINST
        try
        {
            var sum = MD5.HashData(Encoding.UTF8.GetBytes(tunName));
            var guid = new Guid(sum);
            var pnpUtilPath = Path.Combine(Environment.SystemDirectory, "pnputil.exe");
            var deviceId = $@"SWD\Wintun\{guid:B}";

            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(3));
            await Cli.Wrap(pnpUtilPath)
                .WithArguments(["/remove-device", deviceId])
                .ExecuteAsync(cts.Token);
        }
        catch (CommandExecutionException ex) when (ex.ExitCode == errorNoSuchDevInst)
        {
            // Both cores are checked, so one of the devices may already be absent.
        }
        catch (Exception ex)
        {
            Logging.SaveLog(_tag, ex);
        }
    }
}
