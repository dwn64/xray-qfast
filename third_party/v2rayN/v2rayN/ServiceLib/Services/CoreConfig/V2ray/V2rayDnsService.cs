namespace ServiceLib.Services.CoreConfig;

public partial class CoreConfigV2rayService
{
    private SimpleDNSItem ResolveSimpleDnsItem() =>
        context.SimpleDnsItem ?? _config.SimpleDNSItem ?? ConfigDbHandler.InitBuiltinSimpleDNS();

    private void GenDns()
    {
        try
        {
            var item = context.RawDnsItem;
            if (item is { Enabled: true })
            {
                GenDnsCustom();

                if (_coreConfig.routing.domainStrategy != Global.IPIfNonMatch)
                {
                    return;
                }

                // DNS routing
                var dnsNode = JsonUtils.SerializeToNode(_coreConfig.dns);
                if (dnsNode is not JsonObject dnsObj)
                {
                    return;
                }

                dnsObj["tag"] = Global.DnsTag;
                _coreConfig.dns = dnsObj;
                _coreConfig.routing.rules.Insert(0, new RulesItem4Ray
                {
                    inboundTag = [Global.DnsTag],
                    outboundTag = Global.ProxyTag,
                });
                return;
            }
            var simpleDnsItem = ResolveSimpleDnsItem();
            var dnsItem = new Dns4Ray();

            var strategy4Freedom = simpleDnsItem.Strategy4Freedom ?? Global.AsIs;
            //Outbound Freedom domainStrategy
            if (strategy4Freedom.IsNotEmpty() && strategy4Freedom != Global.AsIs)
            {
                var outbound = _coreConfig.outbounds.FirstOrDefault(t => t is { protocol: "freedom", tag: Global.DirectTag });
                if (outbound != null)
                {
                    FillSockoptDomainStrategy(outbound, strategy4Freedom);
                }
            }

            var strategy4Proxy = simpleDnsItem.Strategy4Proxy ?? Global.AsIs;
            //Outbound Proxy domainStrategy
            if (strategy4Proxy.IsNotEmpty() && strategy4Proxy != Global.AsIs)
            {
                var xraySupportConfigTypeNames = Global.XraySupportConfigType
                        .Select(x => x == EConfigType.Hysteria2 ? "hysteria" : Global.ProtocolTypes[x])
                        .ToHashSet();
                _coreConfig.outbounds
                    .Where(t => xraySupportConfigTypeNames.Contains(t.protocol))
                    .ToList()
                    .ForEach(outbound => outbound.targetStrategy = strategy4Proxy);
            }

            var strategy4DialProxy = simpleDnsItem.Strategy4ProxyDial ?? Global.AsIs;
            //Outbound DialProxy domainStrategy
            if (strategy4DialProxy.IsNotEmpty() && strategy4DialProxy != Global.AsIs)
            {
                var xraySupportConfigTypeNames = Global.XraySupportConfigType
                        .Select(x => x == EConfigType.Hysteria2 ? "hysteria" : Global.ProtocolTypes[x])
                        .ToHashSet();
                _coreConfig.outbounds
                    .Where(t => xraySupportConfigTypeNames.Contains(t.protocol))
                    .ToList()
                    .ForEach(outbound =>
                    {
                        FillSockoptDomainStrategy(outbound, strategy4DialProxy);
                    });
            }

            var plan = BuildDnsRoutingPlan(simpleDnsItem);
            var fakeIPMatchDomain = BuildFakeIPMatchDomain(plan, simpleDnsItem);
            if (simpleDnsItem.FakeIP == true)
            {
                GenFakeDns(simpleDnsItem);
            }

            FillDnsServers(dnsItem, plan, fakeIPMatchDomain, simpleDnsItem);
            FillDnsHosts(dnsItem);

            dnsItem.disableFallbackIfMatch = true;
            dnsItem.serveStale = simpleDnsItem.ServeStale is true ? true : null;
            dnsItem.enableParallelQuery = simpleDnsItem.ParallelQuery is true ? true : null;

            if (simpleDnsItem.BlockAAAAQuery == true)
            {
                dnsItem.queryStrategy = "UseIPv4";
            }

            // DNS routing: place internal DNS inboundTag rules before user port/IP catch-all rules
            // so Global mode (port 0-65535 -> proxy) never hijacks direct/bootstrap DNS into a deadlock
            // and Blacklist mode (port 0-65535 -> direct) never leaks remote DNS directly.
            var dnsRoutingRules = new List<RulesItem4Ray>(2)
            {
                new()
                {
                    inboundTag = [Global.DirectDnsTag],
                    outboundTag = Global.DirectTag,
                },
            };

            var finalRule = BuildFinalRule();
            dnsItem.tag = Global.DnsTag;
            dnsRoutingRules.Add(new()
            {
                inboundTag = [Global.DnsTag],
                outboundTag = finalRule.outboundTag,
                balancerTag = finalRule.balancerTag,
            });
            _coreConfig.routing.rules.InsertRange(0, dnsRoutingRules);

            _coreConfig.dns = (JsonObject)JsonUtils.SerializeToNode(dnsItem);
        }
        catch (Exception ex)
        {
            Logging.SaveLog(_tag, ex);
        }
    }

    private void GenFakeDns(SimpleDNSItem simpleDnsItem)
    {
        var rawFakeRange = simpleDnsItem.FakeIPRange ?? _config.SimpleDNSItem?.FakeIPRange;
        var fakeipRange = string.IsNullOrWhiteSpace(rawFakeRange) ? Global.FakeIPRanges.First() : rawFakeRange.Trim();
        var poolSize = 65535L;
        try
        {
            var fakeipNetwork = IPNetwork2.Parse(fakeipRange);
            var totalIPs = fakeipNetwork.Total;
            // see https://github.com/XTLS/Xray-core/blob/6e3322d219140a025285ded1114fe17a5edb74d8/app/dns/fakedns/fake.go#L88
            // if math.Log2(float64(lruSize)) >= float64(rooms) { return errors.New("LRU size is bigger than subnet size").AtError() }
            totalIPs -= 1;
            if (totalIPs > 0)
            {
                poolSize = (totalIPs >= long.MaxValue) ? long.MaxValue : (long)totalIPs;
            }
        }
        catch
        {
            // Ignore
        }
        var fakeDns = new FakeDns4Ray
        {
            ipPool = fakeipRange,
            poolSize = poolSize,
        };
        _coreConfig.fakedns = JsonUtils.SerializeToNode(fakeDns);
        if (simpleDnsItem.FakeIPv6 == true && simpleDnsItem.BlockAAAAQuery != true)
        {
            if (!FakeIPUtils.TryParseIPv6Range(simpleDnsItem.FakeIPv6Range, out var range6, out var poolSize6))
            {
                throw new ArgumentException("Invalid IPv6 FakeIP range.");
            }
            _coreConfig.fakedns = new JsonArray(
                _coreConfig.fakedns,
                JsonUtils.SerializeToNode(new FakeDns4Ray { ipPool = range6, poolSize = poolSize6 }));
        }
    }

    /// <summary>
    /// Side-effect free result of parsing the configured DNS servers and routing rules.
    /// </summary>
    private sealed class DnsRoutingPlan
    {
        public List<string> DirectDns { get; init; } = [];
        public List<string> RemoteDns { get; init; } = [];
        public List<string> BootstrapDns { get; init; } = [];
        public HashSet<string> DnsServerDomains { get; } = new(StringComparer.OrdinalIgnoreCase);
        public HashSet<string> DirectDomainList { get; } = new(StringComparer.OrdinalIgnoreCase);
        public HashSet<string> DirectGeositeList { get; } = new(StringComparer.OrdinalIgnoreCase);
        public HashSet<string> ProxyDomainList { get; } = new(StringComparer.OrdinalIgnoreCase);
        public HashSet<string> ProxyGeositeList { get; } = new(StringComparer.OrdinalIgnoreCase);
        public HashSet<string> ExpectedDomainList { get; } = new(StringComparer.OrdinalIgnoreCase);
        public HashSet<string> ExpectedIPs { get; } = new(StringComparer.OrdinalIgnoreCase);
        public HashSet<string> ExpectedRegions { get; } = new(StringComparer.OrdinalIgnoreCase);
        public bool UseDirectDns { get; set; }
    }

    private DnsRoutingPlan BuildDnsRoutingPlan(SimpleDNSItem simpleDnsItem)
    {
        var plan = new DnsRoutingPlan
        {
            DirectDns = ParseDnsAddresses(simpleDnsItem.DirectDNS, Global.DomainDirectDNSAddress.First()),
            RemoteDns = ParseDnsAddresses(simpleDnsItem.RemoteDNS, Global.DomainRemoteDNSAddress.First()),
            BootstrapDns = ParseDnsAddresses(simpleDnsItem.BootstrapDNS, Global.DomainPureIPDNSAddress.First()),
        };

        // The domain of a DNS server has to be resolved by the bootstrap servers, so gather
        // them from every configured server address in a single pass.
        foreach (var dns in plan.DirectDns.Concat(plan.RemoteDns))
        {
            if (IPAddress.TryParse(dns, out _))
            {
                continue;
            }
            var (domain, _, _, _) = Utils.ParseUrl(dns);
            if (domain != "localhost" && Utils.IsDomain(domain))
            {
                plan.DnsServerDomains.Add($"full:{domain}");
            }
        }

        foreach (var ip in (Utils.String2List(simpleDnsItem.DirectExpectedIPs) ?? [])
                     .Select(s => s.Trim())
                     .Where(s => s.IsNotEmpty()))
        {
            plan.ExpectedIPs.Add(ip);
        }

        foreach (var region in plan.ExpectedIPs
                     .Where(ip => ip.StartsWith(Global.GeoIPPrefix, StringComparison.OrdinalIgnoreCase))
                     .Select(ip => ip[Global.GeoIPPrefix.Length..])
                     .Where(region => region.IsNotEmpty()))
        {
            plan.ExpectedRegions.Add(region);
        }

        var rules = JsonUtils.Deserialize<List<RulesItem>>(context.RoutingItem?.RuleSet) ?? [];
        // The core stops at the first matching rule, so only the first catch-all rule
        // decides whether the default DNS path goes direct.
        var catchAll = rules.FirstOrDefault(it => RoutingRuleUtils.IsCatchAllRule(it));
        plan.UseDirectDns = (catchAll?.OutboundTag
            ?? RoutingRuleUtils.GetFinalOutboundTag(context.RoutingItem)) == Global.DirectTag;
        CollectRoutingDomains(rules, plan);

        return plan;
    }

    private static HashSet<string> BuildFakeIPMatchDomain(DnsRoutingPlan plan, SimpleDNSItem simpleDnsItem)
    {
        var fakeIPMatchDomain = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (simpleDnsItem.FakeIP != true)
        {
            return fakeIPMatchDomain;
        }

        fakeIPMatchDomain.UnionWith(plan.ProxyDomainList);
        fakeIPMatchDomain.UnionWith(plan.ProxyGeositeList);
        if (simpleDnsItem.GlobalFakeIp != false)
        {
            fakeIPMatchDomain.UnionWith(plan.DirectDomainList);
            fakeIPMatchDomain.UnionWith(plan.DirectGeositeList);
            fakeIPMatchDomain.UnionWith(plan.ExpectedDomainList);
        }
        return fakeIPMatchDomain;
    }

    private static void CollectRoutingDomains(List<RulesItem> rules, DnsRoutingPlan plan)
    {
        // A domain keeps the classification of the first (highest priority) rule mentioning it.
        var classifiedDomains = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var rule in rules)
        {
            if (!rule.Enabled || rule.Domain is not { Count: > 0 })
            {
                continue;
            }

            if (rule.RuleType == ERuleType.Routing || rule.OutboundTag == Global.BlockTag)
            {
                continue;
            }

            var isDirect = rule.OutboundTag == Global.DirectTag;
            foreach (var domain in rule.Domain)
            {
                if (domain.StartsWith('#'))
                {
                    continue;
                }

                var normalizedDomain = domain.Replace(Global.RoutingRuleComma, ",");
                if (!classifiedDomains.Add(normalizedDomain))
                {
                    continue;
                }

                if (IsGeositeDomain(normalizedDomain))
                {
                    if (!isDirect)
                    {
                        plan.ProxyGeositeList.Add(normalizedDomain);
                    }
                    else if (plan.ExpectedRegions.Any(region => IsExpectedRegionDomain(normalizedDomain, region)))
                    {
                        plan.ExpectedDomainList.Add(normalizedDomain);
                    }
                    else
                    {
                        plan.DirectGeositeList.Add(normalizedDomain);
                    }
                }
                else if (isDirect)
                {
                    plan.DirectDomainList.Add(normalizedDomain);
                }
                else
                {
                    plan.ProxyDomainList.Add(normalizedDomain);
                }
            }
        }
    }

    private static bool IsGeositeDomain(string domain)
    {
        return domain.StartsWith(Global.GeoSitePrefix) || domain.StartsWith("ext:");
    }

    private static bool IsExpectedRegionDomain(string domain, string region)
    {
        return domain.EndsWith($"-{region}", StringComparison.OrdinalIgnoreCase)
               || domain.EndsWith($"@{region}", StringComparison.OrdinalIgnoreCase)
               || string.Equals(domain, Global.GeoSitePrefix + region, StringComparison.OrdinalIgnoreCase);
    }

    private static List<string> ParseDnsAddresses(string? dnsInput, string defaultAddress)
    {
        static List<string> SplitAndNormalize(string? raw) =>
            (Utils.String2List(raw) ?? [])
                .Select(addr => addr.Trim())
                .Where(addr => addr.IsNotEmpty())
                .Select(addr => addr.StartsWith("dhcp", StringComparison.OrdinalIgnoreCase) ? "localhost" : addr)
                .Distinct()
                .ToList();

        var addresses = SplitAndNormalize(dnsInput);
        if (addresses.Count > 0)
        {
            return addresses;
        }
        var fallback = SplitAndNormalize(defaultAddress);
        return fallback.Count > 0 ? fallback : [defaultAddress];
    }

    /// <summary>
    /// Builds the DNS servers of the generated config. FakeDNS is decided by the caller.
    /// </summary>
    private void FillDnsServers(Dns4Ray dnsItem, DnsRoutingPlan plan, HashSet<string> fakeIPMatchDomain, SimpleDNSItem simpleDnsItem)
    {
        var servers = new List<DnsServer4Ray>();
        var fakeIpEnabled = simpleDnsItem.FakeIP == true;
        var globalFakeIp = fakeIpEnabled && simpleDnsItem.GlobalFakeIp == true;

        if (plan.DnsServerDomains.Count > 0)
        {
            AddDnsServers(plan.BootstrapDns, plan.DnsServerDomains, isDirectDns: true, finalQuery: true);
        }
        if (context.ProtectDomainList.Count > 0)
        {
            AddDnsServers(plan.DirectDns, context.ProtectDomainList, isDirectDns: true, finalQuery: true);
        }

        if (fakeIpEnabled)
        {
            // Always resolve Windows connectivity checks (NCSI) and local/WSL2 hostnames
            // with real DirectDNS IPs so FakeIP never breaks taskbar status or LAN discovery.
            AddDnsServers(plan.DirectDns, [.. Global.FakeDnsBypassDomains], isDirectDns: true, finalQuery: true);

            if (globalFakeIp)
            {
                if (fakeIPMatchDomain.Count > 0)
                {
                    servers.Add(new()
                    {
                        address = "fakedns",
                        domains = fakeIPMatchDomain.ToList(),
                        skipFallback = true,
                    });
                }
            }
            else
            {
                // Smart Split FakeDNS: respect explicit direct domains over broad proxy geosites.
                // Direct/CN rules set finalQuery=true so they never leak into FakeDNS or remote DoH.
                // FakeDNS rules omit finalQuery so internal FakeEnable=false lookups still fall through to RemoteDNS.
                if (plan.ProxyDomainList.Count > 0)
                {
                    servers.Add(new()
                    {
                        address = "fakedns",
                        domains = plan.ProxyDomainList.ToList(),
                        skipFallback = true,
                    });
                }
                AddDnsServers(plan.DirectDns, plan.DirectDomainList, isDirectDns: true, finalQuery: true);
                if (plan.ProxyGeositeList.Count > 0)
                {
                    servers.Add(new()
                    {
                        address = "fakedns",
                        domains = plan.ProxyGeositeList.ToList(),
                        skipFallback = true,
                    });
                }
                AddDnsServers(plan.DirectDns, plan.DirectGeositeList, isDirectDns: true, finalQuery: true);
                AddDnsServers(plan.DirectDns, plan.ExpectedDomainList, isDirectDns: true, finalQuery: false, expectedIPs: plan.ExpectedIPs);
            }
        }
        else
        {
            AddDnsServers(plan.RemoteDns, plan.ProxyDomainList, finalQuery: true);
            AddDnsServers(plan.DirectDns, plan.DirectDomainList, isDirectDns: true, finalQuery: true);
            AddDnsServers(plan.RemoteDns, plan.ProxyGeositeList, finalQuery: true);
            AddDnsServers(plan.DirectDns, plan.DirectGeositeList, isDirectDns: true, finalQuery: true);
            AddDnsServers(plan.DirectDns, plan.ExpectedDomainList, isDirectDns: true, finalQuery: false, expectedIPs: plan.ExpectedIPs);
            AddDnsServers(plan.RemoteDns, plan.ExpectedDomainList, finalQuery: true);
        }

        dnsItem.servers = servers.Select(s => JsonUtils.SerializeToNode(s)!).ToList();
        if (plan.UseDirectDns)
        {
            if (globalFakeIp)
            {
                dnsItem.servers.Add("fakedns");
            }
            foreach (var dns in plan.DirectDns)
            {
                var dnsServer = CreateDnsServer(dns, null);
                dnsServer.tag = Global.DirectDnsTag;
                dnsServer.skipFallback = false;
                dnsItem.servers.Add(JsonUtils.SerializeToNode(dnsServer)!);
            }
        }
        else
        {
            // In Whitelist/Global mode with FakeIP enabled, place "fakedns" ahead of RemoteDns
            // so TUN port-53 queries for unmatched overseas domains return FakeIP in <0.1ms locally
            // and let the remote proxy node resolve DNS (0 extra RTT), while internal FakeEnable=false
            // lookups transparently skip FakeDNS and use RemoteDns.
            if (fakeIpEnabled)
            {
                dnsItem.servers.Add("fakedns");
            }
            // The trailing default servers stay as plain addresses.
            dnsItem.servers.AddRange(JsonUtils.SerializeToArray(plan.RemoteDns)!);
        }
        return;

        void AddDnsServers(List<string> dnsAddresses, HashSet<string>? domains, bool isDirectDns = false,
            bool finalQuery = true, HashSet<string>? expectedIPs = null, bool skipFallback = true)
        {
            if (domains is { Count: 0 } || dnsAddresses.Count == 0)
            {
                return;
            }

            var canFinalize = finalQuery && (expectedIPs == null || expectedIPs.Count == 0);
            for (var i = 0; i < dnsAddresses.Count; i++)
            {
                var dnsServer = CreateDnsServer(dnsAddresses[i], domains, expectedIPs);
                dnsServer.tag = isDirectDns ? Global.DirectDnsTag : null;
                dnsServer.finalQuery = canFinalize && i == dnsAddresses.Count - 1 ? true : null;
                dnsServer.skipFallback = skipFallback;
                servers.Add(dnsServer);
            }
        }

        static DnsServer4Ray CreateDnsServer(string dnsAddress, HashSet<string>? domains, HashSet<string>? expectedIPs = null)
        {
            string addressFinal;
            int? portFinal = null;
            if (IPAddress.TryParse(dnsAddress, out _))
            {
                // Bare IPs (including bare IPv6) must not go through URL parsing, otherwise the
                // last colon group of an IPv6 address could be taken as a port.
                addressFinal = dnsAddress;
            }
            else
            {
                var (domain, scheme, port, _) = Utils.ParseUrl(dnsAddress);
                addressFinal = dnsAddress;
                if (scheme.IsNullOrEmpty() || scheme.StartsWith("udp", StringComparison.OrdinalIgnoreCase))
                {
                    addressFinal = domain;
                    portFinal = port > 0 ? port : null;
                }
                else if (scheme.StartsWith("tcp", StringComparison.OrdinalIgnoreCase))
                {
                    addressFinal = scheme + "://" + domain;
                    portFinal = port > 0 ? port : null;
                }
            }

            return new DnsServer4Ray
            {
                address = addressFinal,
                port = portFinal,
                skipFallback = true,
                domains = domains is { Count: > 0 } ? domains.ToList() : null,
                expectedIPs = expectedIPs is { Count: > 0 } ? expectedIPs.ToList() : null,
            };
        }
    }

    private void FillDnsHosts(Dns4Ray dnsItem)
    {
        var simpleDNSItem = ResolveSimpleDnsItem();
        if (simpleDNSItem.AddCommonHosts == false && simpleDNSItem.UseSystemHosts == false && simpleDNSItem.Hosts.IsNullOrEmpty())
        {
            return;
        }
        dnsItem.hosts ??= new Dictionary<string, JsonNode>();
        if (simpleDNSItem.AddCommonHosts == true)
        {
            dnsItem.hosts = Global.PredefinedHosts.ToDictionary(
                kvp => kvp.Key,
                kvp => (JsonNode)JsonUtils.SerializeToArray(kvp.Value)
            );
        }

        if (simpleDNSItem.UseSystemHosts == true)
        {
            var systemHosts = Utils.GetSystemHosts();
            var normalHost = dnsItem.hosts;

            if (normalHost != null && systemHosts?.Count > 0)
            {
                foreach (var host in systemHosts)
                {
                    normalHost.TryAdd(host.Key, JsonUtils.SerializeToArray(new List<string> { host.Value }));
                }
            }
        }

        foreach (var kvp in Utils.ParseHostsToDictionary(simpleDNSItem.Hosts))
        {
            dnsItem.hosts[kvp.Key] = JsonUtils.SerializeToArray(kvp.Value);
        }
    }

    private void GenDnsCustom()
    {
        try
        {
            var item = context.RawDnsItem;
            var customDNS = context.IsTunEnabled ? item?.TunDNS : item?.NormalDNS;
            var domainStrategy4Freedom = item?.DomainStrategy4Freedom;
            if (customDNS.IsNullOrEmpty())
            {
                customDNS = EmbedUtils.GetEmbedText(Global.DNSV2rayNormalFileName);
            }

            //Outbound Freedom domainStrategy
            if (domainStrategy4Freedom.IsNotEmpty())
            {
                var outbound = _coreConfig.outbounds.FirstOrDefault(t => t is { protocol: "freedom", tag: Global.DirectTag });
                if (outbound != null)
                {
                    outbound.streamSettings ??= new();
                    outbound.streamSettings.sockopt ??= new();
                    outbound.streamSettings.sockopt.domainStrategy = domainStrategy4Freedom;
                }
            }

            var node = JsonUtils.ParseJson(customDNS);
            if (node is not JsonObject obj)
            {
                List<string> servers = [];
                var arrDNS = customDNS.Split(',');
                foreach (var str in arrDNS)
                {
                    servers.Add(str);
                }
                obj = new JsonObject { ["servers"] = JsonUtils.SerializeToNode(servers) };
            }

            // Append to dns settings
            if (item.UseSystemHosts)
            {
                var systemHosts = Utils.GetSystemHosts();
                if (systemHosts.Count > 0)
                {
                    var normalHost1 = obj["hosts"];
                    if (normalHost1 != null)
                    {
                        foreach (var host in systemHosts)
                        {
                            if (normalHost1[host.Key] != null)
                            {
                                continue;
                            }

                            normalHost1[host.Key] = host.Value;
                        }
                    }
                }
            }
            var normalHost = obj["hosts"];
            if (normalHost != null)
            {
                foreach (var hostProp in normalHost.AsObject().ToList())
                {
                    if (hostProp.Value is JsonValue value && value.TryGetValue<string>(out var ip))
                    {
                        normalHost[hostProp.Key] = new JsonArray(ip);
                    }
                }
            }

            FillDnsDomainsCustom(obj);

            _coreConfig.dns = obj;
        }
        catch (Exception ex)
        {
            Logging.SaveLog(_tag, ex);
        }
    }

    private void FillDnsDomainsCustom(JsonNode dns)
    {
        var servers = dns["servers"];
        if (servers == null)
        {
            return;
        }

        var domainList = context.ProtectDomainList;
        if (domainList.Count <= 0)
        {
            return;
        }

        var dnsItem = context.RawDnsItem;
        var dnsServer = new DnsServer4Ray()
        {
            address = string.IsNullOrEmpty(dnsItem?.DomainDNSAddress) ? Global.DomainPureIPDNSAddress.FirstOrDefault() : dnsItem?.DomainDNSAddress,
            skipFallback = true,
            domains = domainList.ToList(),
        };
        servers.AsArray().Add(JsonUtils.SerializeToNode(dnsServer));
    }

    private void FillSockoptDomainStrategy(Outbounds4Ray outbound, string? domainStrategy, bool skipHappyEyeballs = false)
    {
        if (domainStrategy.IsNullOrEmpty())
        {
            return;
        }
        outbound.streamSettings ??= new();
        outbound.streamSettings.sockopt ??= new();
        var sockopt = outbound.streamSettings.sockopt;
        sockopt.domainStrategy = domainStrategy;

        if (skipHappyEyeballs || ResolveSimpleDnsItem().EnableHappyEyeballs != true)
        {
            return;
        }
        var happyEyeballsItem = _config.HappyEyeballs4RayItem ?? new()
        {
            TryDelayMs = 250,
            PrioritizeIPv6 = false,
            Interleave = 1,
            MaxConcurrentTry = 4,
        };
        sockopt.happyEyeballs ??= new();
        var happyEyeballs = sockopt.happyEyeballs;
        happyEyeballs.tryDelayMs = happyEyeballsItem.TryDelayMs;
        happyEyeballs.prioritizeIPv6 = happyEyeballsItem.PrioritizeIPv6;
        happyEyeballs.interleave = happyEyeballsItem.Interleave;
        happyEyeballs.maxConcurrentTry = happyEyeballsItem.MaxConcurrentTry;
    }
}
