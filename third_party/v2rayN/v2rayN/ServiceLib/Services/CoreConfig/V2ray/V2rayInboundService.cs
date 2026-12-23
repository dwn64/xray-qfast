namespace ServiceLib.Services.CoreConfig;

public partial class CoreConfigV2rayService
{
    private void GenInbounds()
    {
        try
        {
            var listen = "0.0.0.0";
            var listenPort = AppManager.Instance.GetLocalPort(EInboundProtocol.socks);
            _coreConfig.inbounds = [];
            var inboundConf = _config.Inbound.First();
            var inbound = BuildInbound(inboundConf, EInboundProtocol.socks, true);
            var isUsingLocalMixedPort = _node.Address == Global.Loopback && _node.Port == listenPort;

            if (!context.IsTunEnabled || !isUsingLocalMixedPort)
            {
                _coreConfig.inbounds.Add(inbound);

                if (inboundConf.SecondLocalPortEnabled)
                {
                    var inbound2 = BuildInbound(inboundConf, EInboundProtocol.socks2, true);
                    _coreConfig.inbounds.Add(inbound2);
                }

                if (inboundConf.AllowLANConn)
                {
                    if (inboundConf.NewPort4LAN)
                    {
                        var inbound3 = BuildInbound(inboundConf, EInboundProtocol.socks3, true);
                        inbound3.listen = listen;
                        _coreConfig.inbounds.Add(inbound3);

                        // auth
                        if (inboundConf.User.IsNotEmpty() && inboundConf.Pass.IsNotEmpty())
                        {
                            inbound3.settings.auth = "password";
                            inbound3.settings.accounts =
                            [
                                new()
                                {
                                    user = inboundConf.User,
                                    pass = inboundConf.Pass,
                                },

                            ];
                        }
                    }
                    else
                    {
                        inbound.listen = listen;
                    }
                }
            }

            if (context.IsTunEnabled)
            {
                if (_config.TunModeItem.Mtu <= 0)
                {
                    _config.TunModeItem.Mtu = 1500;
                }
                var tunInbound =
                    JsonUtils.Deserialize<Inbounds4Ray>(EmbedUtils.GetEmbedText(Global.V2raySampleTunInbound)) ??
                    new Inbounds4Ray();
                tunInbound.settings.name = context.IsMacOS ? $"utun{Random.Shared.Next(99)}" : "xray_tun";
                tunInbound.settings.MTU = _config.TunModeItem.Mtu;

                var address = _config.TunModeItem.IPv4Address.NullIfEmpty() ?? Global.TunIPv4Address.First();
                tunInbound.settings.gateway = [address];
                // Point the TUN adapter's DNS at its own subnet peer (e.g. 172.18.0.1/30 -> 172.18.0.2)
                // so it never collides with 1.1.1.1/8.8.8.8 on physical NICs (ensuring Xray's tunOnlyDNS
                // always skips it) and stays inside gateway even when RouteExcludeAddress excludes public CIDRs.
                if (TryDeriveTunDnsPeer(address, out var tunDnsPeer))
                {
                    tunInbound.settings.dns = [tunDnsPeer];
                }
                // Without ::/0, IPv6 bypasses the tunnel. Skip it only when the host has no global IPv6
                // address and EnableIPv6Address is off; NAT66 hosts have only ULA addresses.
                var routeIPv6 = _config.TunModeItem.EnableIPv6Address || context.HasGlobalIPv6Address;
                tunInbound.settings.autoSystemRoutingTable = routeIPv6
                    ? ["0.0.0.0/0", "::/0"]
                    : ["0.0.0.0/0"];
                if (_config.TunModeItem.EnableIPv6Address == true)
                {
                    var address6 = _config.TunModeItem.IPv6Address.NullIfEmpty() ?? Global.TunIPv6Address.First();
                    tunInbound.settings.gateway.Add(address6);
                }

                var bindInterface = NetworkUtils.GetRealBindInterfaceName(_config.CoreBasicItem.BindInterface);
                tunInbound.settings.autoOutboundsInterface = bindInterface.IsNullOrEmpty()
                    ? "auto"
                    : bindInterface;
                tunInbound.sniffing = JsonUtils.DeepCopy(inbound.sniffing) ?? new Sniffing4Ray
                {
                    enabled = inbound.sniffing.enabled,
                    destOverride = inbound.sniffing.destOverride?.ToList() ?? ["http", "tls"],
                };
                tunInbound.sniffing.routeOnly = _config.TunModeItem.XrayRouteOnly;

                if (context.IsWindows && _config.TunModeItem.StrictRoute == true)
                {
                    tunInbound.settings.autoSystemWfpBlockLeak = ["dns", "misconfigtun"];
                }
                if (context.IsLinux)
                {
                    tunInbound.settings.autoSystemDnsToGateway = _config.TunModeItem.AutoSystemDnsToGateway;
                }

                if (_config.TunModeItem.RouteExcludeAddress is { Count: > 0 })
                {
                    var wholeInternet = IPNetwork2.Parse("0.0.0.0/0");
                    var wholeInternetV6 = IPNetwork2.Parse("::/0");

                    var excludeList = _config.TunModeItem.RouteExcludeAddress
                        .Select(x => IPNetwork2.TryParse(x?.Trim(), out var net) ? net : null)
                        .Where(x => x != null)
                        .ToList();

                    var includeList = new List<IPNetwork2> { wholeInternet };
                    var includeListV6 = routeIPv6
                        ? new List<IPNetwork2> { wholeInternetV6 }
                        : new List<IPNetwork2>();

                    foreach (var exclude in excludeList)
                    {
                        var temp = new List<IPNetwork2>();
                        if (exclude.AddressFamily == AddressFamily.InterNetwork)
                        {
                            foreach (var net in includeList)
                            {
                                temp.AddRange(net.Subtract(exclude));
                            }
                            includeList = temp;
                        }
                        else if (exclude.AddressFamily == AddressFamily.InterNetworkV6)
                        {
                            foreach (var net in includeListV6)
                            {
                                temp.AddRange(net.Subtract(exclude));
                            }
                            includeListV6 = temp;
                        }
                    }

                    includeList = IPNetwork2.Supernet(includeList.ToArray()).ToList();
                    includeListV6 = IPNetwork2.Supernet(includeListV6.ToArray()).ToList();

                    tunInbound.settings.autoSystemRoutingTable = includeList.Select(x => x.ToString())
                        .Concat(includeListV6.Select(x => x.ToString())).ToList();
                }

                _coreConfig.inbounds.Add(tunInbound);
            }
        }
        catch (Exception ex)
        {
            Logging.SaveLog(_tag, ex);
        }
    }

    private Inbounds4Ray BuildInbound(InItem inItem, EInboundProtocol protocol, bool bSocks)
    {
        var result = EmbedUtils.GetEmbedText(Global.V2raySampleInbound);
        if (result.IsNullOrEmpty())
        {
            return new();
        }

        var inbound = JsonUtils.Deserialize<Inbounds4Ray>(result);
        if (inbound == null)
        {
            return new();
        }
        inbound.tag = protocol.ToString();
        inbound.port = inItem.LocalPort + (int)protocol;
        inbound.protocol = nameof(EInboundProtocol.mixed);
        inbound.settings.udp = inItem.UdpEnabled;
        inbound.sniffing.enabled = inItem.SniffingEnabled;
        var destOverride = (inItem.DestOverride ?? ["http", "tls"])
            .Where(x => !string.IsNullOrWhiteSpace(x))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();
        if ((context.SimpleDnsItem ?? _config.SimpleDNSItem)?.FakeIP == true)
        {
            if (inbound.sniffing.enabled == true)
            {
                if (!destOverride.Contains("fakedns", StringComparer.OrdinalIgnoreCase))
                {
                    destOverride.Insert(0, "fakedns");
                }
                inbound.sniffing.destOverride = destOverride;
                inbound.sniffing.routeOnly = inItem.RouteOnly;
            }
            else
            {
                inbound.sniffing = new()
                {
                    enabled = true,
                    destOverride = ["fakedns"],
                    metadataOnly = true,
                    routeOnly = inItem.RouteOnly,
                };
            }
        }
        else
        {
            destOverride.RemoveAll(x => string.Equals(x, "fakedns", StringComparison.OrdinalIgnoreCase));
            inbound.sniffing.destOverride = destOverride;
            inbound.sniffing.routeOnly = inItem.RouteOnly;
        }

        return inbound;
    }

    public static bool TryDeriveTunDnsPeer(string cidr, out string peerIp)
    {
        peerIp = string.Empty;
        if (string.IsNullOrWhiteSpace(cidr))
        {
            return false;
        }
        var slash = cidr.IndexOf('/');
        if (slash <= 0 || slash >= cidr.Length - 1)
        {
            return false;
        }
        if (!IPAddress.TryParse(cidr[..slash].Trim(), out var ip) || ip.AddressFamily != AddressFamily.InterNetwork)
        {
            return false;
        }
        if (!int.TryParse(cidr[(slash + 1)..].Trim(), out var prefixLen) || prefixLen < 8 || prefixLen > 30)
        {
            return false;
        }

        var bytes = ip.GetAddressBytes();
        var hostVal = ((ulong)bytes[0] << 24) | ((ulong)bytes[1] << 16) | ((ulong)bytes[2] << 8) | bytes[3];
        var mask = (0xFFFF_FFFFUL << (32 - prefixLen)) & 0xFFFF_FFFFUL;
        var network = hostVal & mask;
        var broadcast = network | (~mask & 0xFFFF_FFFFUL);
        if (hostVal <= network || hostVal >= broadcast)
        {
            return false;
        }

        var candidate = hostVal + 1;
        if (candidate >= broadcast || candidate <= network)
        {
            candidate = hostVal - 1;
        }
        if (candidate <= network || candidate >= broadcast || candidate == hostVal)
        {
            return false;
        }

        peerIp = new IPAddress(
        [
            (byte)((candidate >> 24) & 0xFF),
            (byte)((candidate >> 16) & 0xFF),
            (byte)((candidate >> 8) & 0xFF),
            (byte)(candidate & 0xFF),
        ]).ToString();
        return true;
    }
}
