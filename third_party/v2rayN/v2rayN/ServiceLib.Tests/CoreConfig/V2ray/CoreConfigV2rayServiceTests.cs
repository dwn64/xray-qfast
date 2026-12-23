namespace ServiceLib.Tests.CoreConfig.V2ray;

public class CoreConfigV2rayServiceTests
{
    [Test]
    public async Task GenerateClientConfigContent_ShouldGenerateBasicProxyConfig()
    {
        var config = CoreConfigTestFactory.CreateConfig(ECoreType.Xray);
        CoreConfigTestFactory.BindAppManagerConfig(config);
        var node = CoreConfigTestFactory.CreateVmessNode(ECoreType.Xray);
        var context = CoreConfigTestFactory.CreateContext(config, node, ECoreType.Xray);

        var result = new CoreConfigV2rayService(context).GenerateClientConfigContent();

        await result.Success.Should().BeTrue();
        await result.Data.Should().NotBeNull();

        var v2rayConfig = JsonUtils.Deserialize<V2rayConfig>(result.Data!.ToString());
        await v2rayConfig.Should().NotBeNull();
        await v2rayConfig!.outbounds.Should().Contain(o => o.tag == Global.ProxyTag && o.protocol == "vmess");
        await v2rayConfig.inbounds.Should().Contain(i => i.protocol == nameof(EInboundProtocol.mixed));
    }

    [Test]
    public async Task GenerateClientConfigContent_HttpOutbound_ShouldEmitHeadersInSettings()
    {
        var config = CoreConfigTestFactory.CreateConfig(ECoreType.Xray);
        CoreConfigTestFactory.BindAppManagerConfig(config);
        var node = CoreConfigTestFactory.CreateHttpNode(ECoreType.Xray);
        node.SetProtocolExtra(node.GetProtocolExtra() with
        {
            HttpHeaders = "{\"User-Agent\":\"v2rayN\",\"Set-Cookie\":[\"a=1\",\"b=2\"]}",
        });
        var context = CoreConfigTestFactory.CreateContext(config, node, ECoreType.Xray);

        var result = new CoreConfigV2rayService(context).GenerateClientConfigContent();

        await result.Success.Should().BeTrue();
        var cfg = JsonUtils.Deserialize<V2rayConfig>(result.Data!.ToString())!;
        var outbound = cfg.outbounds.First(o => o.tag == Global.ProxyTag && o.protocol == "http");

        await outbound.settings.address!.ToString().Should().BeEqualTo("proxy.example.com");
        await outbound.settings.port.Should().BeEqualTo(8080);
        await outbound.settings.user.Should().BeEqualTo("user");
        await outbound.settings.pass.Should().BeEqualTo("pass");
        await outbound.settings.level.Should().BeEqualTo(1);
        await outbound.settings.headers.Should().NotBeNull();
        var headers = JsonUtils.ParseJson(outbound.settings.headers!.ToString());
        await headers["User-Agent"]!.GetValue<string>().Should().BeEqualTo("v2rayN");
        await headers["Set-Cookie"]!.AsArray()
            .Select(item => item!.GetValue<string>())
            .Should().BeEquivalentTo(["a=1", "b=2"]);
    }

    [Test]
    public async Task GenerateClientConfigContent_PolicyGroup_ShouldExpandChildrenAndBuildBalancer()
    {
        var config = CoreConfigTestFactory.CreateConfig(ECoreType.Xray);
        CoreConfigTestFactory.BindAppManagerConfig(config);

        var n1 = CoreConfigTestFactory.CreateSocksNode(ECoreType.Xray, "n1", "node-1");
        var n2 = CoreConfigTestFactory.CreateSocksNode(ECoreType.Xray, "n2", "node-2");
        var group = CoreConfigTestFactory.CreatePolicyGroupNode(ECoreType.Xray, "g1", "group",
            [n1.IndexId, n2.IndexId]);

        var context = CoreConfigTestFactory.CreateContext(config, group, ECoreType.Xray);
        context.AllProxiesMap[n1.IndexId] = n1;
        context.AllProxiesMap[n2.IndexId] = n2;
        context.AllProxiesMap[group.IndexId] = group;

        var result = new CoreConfigV2rayService(context).GenerateClientConfigContent();

        await result.Success.Should().BeTrue();
        var cfg = JsonUtils.Deserialize<V2rayConfig>(result.Data!.ToString())!;

        await cfg.outbounds.Should().Contain(o => o.tag.StartsWith("proxy-1-", StringComparison.Ordinal));
        await cfg.outbounds.Should().Contain(o => o.tag.StartsWith("proxy-2-", StringComparison.Ordinal));
        await cfg.routing.balancers.Should().NotBeNull();
        await cfg.routing.balancers!.Should().Contain(b => b.tag == Global.ProxyTag + Global.BalancerTagSuffix);
    }

    [Test]
    public async Task GenerateClientConfigContent_ProxyChain_ShouldBuildDialerProxyChain()
    {
        var config = CoreConfigTestFactory.CreateConfig(ECoreType.Xray);
        CoreConfigTestFactory.BindAppManagerConfig(config);

        var n1 = CoreConfigTestFactory.CreateSocksNode(ECoreType.Xray, "n1", "node-1");
        var n2 = CoreConfigTestFactory.CreateSocksNode(ECoreType.Xray, "n2", "node-2");
        var chain = CoreConfigTestFactory.CreateProxyChainNode(ECoreType.Xray, "c1", "chain", [n1.IndexId, n2.IndexId]);

        var context = CoreConfigTestFactory.CreateContext(config, chain, ECoreType.Xray);
        context.AllProxiesMap[n1.IndexId] = n1;
        context.AllProxiesMap[n2.IndexId] = n2;
        context.AllProxiesMap[chain.IndexId] = chain;

        var result = new CoreConfigV2rayService(context).GenerateClientConfigContent();

        await result.Success.Should().BeTrue();
        var cfg = JsonUtils.Deserialize<V2rayConfig>(result.Data!.ToString())!;

        await cfg.outbounds.Should().Contain(o => o.tag.StartsWith("chain-proxy-1-", StringComparison.Ordinal));
        var hasDialerChain = cfg.outbounds.Any(o =>
            o.tag == Global.ProxyTag
            && o.streamSettings is not null
            && o.streamSettings.sockopt is not null
            && (o.streamSettings.sockopt.dialerProxy ?? string.Empty).StartsWith("chain-proxy-1-",
                StringComparison.Ordinal));
        await hasDialerChain.Should().BeTrue();
    }

    [Test]
    public async Task GenerateClientConfigContent_PolicyGroupWithProxyChain_ShouldBuildCombinedOutbounds()
    {
        var config = CoreConfigTestFactory.CreateConfig(ECoreType.Xray);
        CoreConfigTestFactory.BindAppManagerConfig(config);

        var n1 = CoreConfigTestFactory.CreateSocksNode(ECoreType.Xray, "n1", "node-1");
        var n2 = CoreConfigTestFactory.CreateSocksNode(ECoreType.Xray, "n2", "node-2");
        var n3 = CoreConfigTestFactory.CreateSocksNode(ECoreType.Xray, "n3", "node-3");
        var chain = CoreConfigTestFactory.CreateProxyChainNode(ECoreType.Xray, "c1", "chain", [n1.IndexId, n2.IndexId]);
        var group = CoreConfigTestFactory.CreatePolicyGroupNode(ECoreType.Xray, "g1", "group",
            [chain.IndexId, n3.IndexId]);

        var context = CoreConfigTestFactory.CreateContext(config, group, ECoreType.Xray);
        context.AllProxiesMap[n1.IndexId] = n1;
        context.AllProxiesMap[n2.IndexId] = n2;
        context.AllProxiesMap[n3.IndexId] = n3;
        context.AllProxiesMap[chain.IndexId] = chain;
        context.AllProxiesMap[group.IndexId] = group;

        var result = new CoreConfigV2rayService(context).GenerateClientConfigContent();

        await result.Success.Should().BeTrue();
        var cfg = JsonUtils.Deserialize<V2rayConfig>(result.Data!.ToString())!;

        await cfg.outbounds.Should().Contain(o => o.tag.StartsWith("proxy-1-", StringComparison.Ordinal));
        await cfg.outbounds.Should().Contain(o => o.tag.StartsWith("chain-proxy-1-", StringComparison.Ordinal));
        await cfg.outbounds.Should().Contain(o => o.tag.StartsWith("proxy-2-", StringComparison.Ordinal));
        await cfg.routing.balancers.Should().NotBeNull();
        await cfg.routing.balancers!.Should().Contain(b => b.tag == Global.ProxyTag + Global.BalancerTagSuffix);
    }

    [Test]
    public async Task GenerateClientConfigContent_ProxyChainWithPolicyGroup_ShouldBuildClonedChainBranches()
    {
        var config = CoreConfigTestFactory.CreateConfig(ECoreType.Xray);
        CoreConfigTestFactory.BindAppManagerConfig(config);

        var n1 = CoreConfigTestFactory.CreateSocksNode(ECoreType.Xray, "n1", "node-1");
        var n2 = CoreConfigTestFactory.CreateSocksNode(ECoreType.Xray, "n2", "node-2");
        var n3 = CoreConfigTestFactory.CreateSocksNode(ECoreType.Xray, "n3", "node-3");
        var group = CoreConfigTestFactory.CreatePolicyGroupNode(ECoreType.Xray, "g1", "group",
            [n1.IndexId, n2.IndexId]);
        var chain = CoreConfigTestFactory.CreateProxyChainNode(ECoreType.Xray, "c1", "chain",
            [group.IndexId, n3.IndexId]);

        var context = CoreConfigTestFactory.CreateContext(config, chain, ECoreType.Xray);
        context.AllProxiesMap[n1.IndexId] = n1;
        context.AllProxiesMap[n2.IndexId] = n2;
        context.AllProxiesMap[n3.IndexId] = n3;
        context.AllProxiesMap[group.IndexId] = group;
        context.AllProxiesMap[chain.IndexId] = chain;

        var result = new CoreConfigV2rayService(context).GenerateClientConfigContent();

        await result.Success.Should().BeTrue();
        var cfg = JsonUtils.Deserialize<V2rayConfig>(result.Data!.ToString())!;

        await cfg.outbounds.Should().Contain(o => o.tag.StartsWith("chain-proxy-1-group-1-", StringComparison.Ordinal));
        await cfg.outbounds.Should().Contain(o => o.tag.StartsWith("chain-proxy-1-group-2-", StringComparison.Ordinal));

        var proxyCloneCount = cfg.outbounds.Count(o => o.tag.StartsWith("proxy-clone-", StringComparison.Ordinal));
        await proxyCloneCount.Should().BeEqualTo(2);

        var allCloneDialersPointToGroupBranches = cfg.outbounds
            .Where(o => o.tag.StartsWith("proxy-clone-", StringComparison.Ordinal))
            .All(o => (o.streamSettings?.sockopt?.dialerProxy ?? string.Empty).StartsWith("chain-proxy-1-group-",
                StringComparison.Ordinal));
        await allCloneDialersPointToGroupBranches.Should().BeTrue();

        await cfg.routing.balancers.Should().NotBeNull();
        await cfg.routing.balancers!.Should().Contain(b => b.tag == Global.ProxyTag + Global.BalancerTagSuffix);
    }

    [Test]
    public async Task GenerateClientConfigContent_RoutingSplit_DirectAndBlock_ShouldApplyRules()
    {
        var config = CoreConfigTestFactory.CreateConfig(ECoreType.Xray);
        CoreConfigTestFactory.BindAppManagerConfig(config);

        var node = CoreConfigTestFactory.CreateVmessNode(ECoreType.Xray, "n-main", "main");
        var context = CoreConfigTestFactory.CreateContext(config, node, ECoreType.Xray) with
        {
            RoutingItem = new RoutingItem
            {
                Id = "r-split-1",
                Remarks = "split-direct-block",
                RuleSet = JsonUtils.Serialize(new List<RulesItem>
                {
                    new()
                    {
                        Enabled = true,
                        RuleType = ERuleType.Routing,
                        OutboundTag = Global.DirectTag,
                        Domain = ["full:direct.example.com"],
                    },
                    new()
                    {
                        Enabled = true,
                        RuleType = ERuleType.Routing,
                        OutboundTag = Global.BlockTag,
                        Domain = ["full:block.example.com"],
                    }
                }),
                DomainStrategy = Global.AsIs,
                DomainStrategy4Singbox = string.Empty,
            }
        };

        var result = new CoreConfigV2rayService(context).GenerateClientConfigContent();

        await result.Success.Should().BeTrue();
        var cfg = JsonUtils.Deserialize<V2rayConfig>(result.Data!.ToString())!;

        var hasDirectRule = cfg.routing.rules.Any(r =>
            r.domain != null
            && r.domain.Contains("full:direct.example.com")
            && r.outboundTag == Global.DirectTag);
        await hasDirectRule.Should().BeTrue();

        var hasBlockRule = cfg.routing.rules.Any(r =>
            r.domain != null
            && r.domain.Contains("full:block.example.com")
            && r.outboundTag == Global.BlockTag);
        await hasBlockRule.Should().BeTrue();
    }

    [Test]
    public async Task GenerateClientConfigContent_RoutingSplit_ByRemark_ShouldGenerateTargetOutbound()
    {
        var config = CoreConfigTestFactory.CreateConfig(ECoreType.Xray);
        CoreConfigTestFactory.BindAppManagerConfig(config);

        var node = CoreConfigTestFactory.CreateVmessNode(ECoreType.Xray, "n-main", "main");
        var routeNode = CoreConfigTestFactory.CreateSocksNode(ECoreType.Xray, "n-route", "route-node");

        var context = CoreConfigTestFactory.CreateContext(config, node, ECoreType.Xray) with
        {
            RoutingItem = new RoutingItem
            {
                Id = "r-split-2",
                Remarks = "split-remark",
                RuleSet = JsonUtils.Serialize(new List<RulesItem>
                {
                    new()
                    {
                        Enabled = true,
                        RuleType = ERuleType.Routing,
                        OutboundTag = routeNode.Remarks,
                        Domain = ["full:route.example.com"],
                    }
                }),
                DomainStrategy = Global.AsIs,
                DomainStrategy4Singbox = string.Empty,
            }
        };
        context.AllProxiesMap[$"remark:{routeNode.Remarks}"] = routeNode;

        var result = new CoreConfigV2rayService(context).GenerateClientConfigContent();

        await result.Success.Should().BeTrue();
        var cfg = JsonUtils.Deserialize<V2rayConfig>(result.Data!.ToString())!;
        var expectedPrefix = $"{routeNode.IndexId}-{Global.ProxyTag}-{routeNode.Remarks}";

        await cfg.outbounds.Should().Contain(o => o.tag.StartsWith(expectedPrefix, StringComparison.Ordinal));
        var hasRouteRule = cfg.routing.rules.Any(r =>
            r.domain != null
            && r.domain.Contains("full:route.example.com")
            && (r.outboundTag ?? string.Empty).StartsWith(expectedPrefix, StringComparison.Ordinal));
        await hasRouteRule.Should().BeTrue();
    }

    [Test]
    public async Task GenerateClientConfigContent_DirectExpectedIPs_ShouldApplyExpectedIPsToDirectDnsServer()
    {
        var config = CoreConfigTestFactory.CreateConfigWithDirectExpectedIPs(ECoreType.Xray, "192.168.0.0/16,geoip:cn");
        CoreConfigTestFactory.BindAppManagerConfig(config);

        var node = CoreConfigTestFactory.CreateVmessNode(ECoreType.Xray, "n-main", "main");
        var context = CoreConfigTestFactory.CreateContext(config, node, ECoreType.Xray) with
        {
            RoutingItem = new RoutingItem
            {
                Id = "r-dns-direct-expected",
                Remarks = "dns-direct-expected",
                RuleSet = JsonUtils.Serialize(new List<RulesItem>
                {
                    new()
                    {
                        Enabled = true,
                        RuleType = ERuleType.DNS,
                        OutboundTag = Global.DirectTag,
                        Domain = ["geosite:cn"],
                    }
                }),
                DomainStrategy = Global.AsIs,
                DomainStrategy4Singbox = string.Empty,
            }
        };

        var result = new CoreConfigV2rayService(context).GenerateClientConfigContent();

        await result.Success.Should().BeTrue();
        var cfg = JsonUtils.Deserialize<V2rayConfig>(result.Data!.ToString())!;
        var dns = JsonUtils.Deserialize<Dns4Ray>(JsonUtils.Serialize(cfg.dns))!;

        var dnsServers = dns.servers
            .Select(s => JsonUtils.Deserialize<DnsServer4Ray>(JsonUtils.Serialize(s)))
            .Where(s => s is not null)
            .Cast<DnsServer4Ray>()
            .ToList();

        var hasExpectedServer = dnsServers.Any(s =>
            (s.tag ?? string.Empty).StartsWith(Global.DirectDnsTag, StringComparison.Ordinal)
            && s.domains?.Contains("geosite:cn") == true
            && s.expectedIPs?.Contains("192.168.0.0/16") == true
            && s.expectedIPs?.Contains("geoip:cn") == true);
        await hasExpectedServer.Should().BeTrue();
    }

    [Test]
    public async Task GenerateClientConfigContent_BootstrapDNS_ShouldApplyToDnsServerDomains()
    {
        var bootstrapDns = "8.8.8.8";
        var config = CoreConfigTestFactory.CreateConfigWithBootstrapDNS(ECoreType.Xray, bootstrapDns);
        config.SimpleDNSItem.DirectDNS = "https://dns-direct.example/dns-query";
        config.SimpleDNSItem.RemoteDNS = "https://dns-remote.example/dns-query";
        CoreConfigTestFactory.BindAppManagerConfig(config);

        var node = CoreConfigTestFactory.CreateVmessNode(ECoreType.Xray, "n-main", "main");
        var context = CoreConfigTestFactory.CreateContext(config, node, ECoreType.Xray);

        var result = new CoreConfigV2rayService(context).GenerateClientConfigContent();

        await result.Success.Should().BeTrue();
        var cfg = JsonUtils.Deserialize<V2rayConfig>(result.Data!.ToString())!;
        var dns = JsonUtils.Deserialize<Dns4Ray>(JsonUtils.Serialize(cfg.dns))!;

        var dnsServers = dns.servers
            .Select(s => JsonUtils.Deserialize<DnsServer4Ray>(JsonUtils.Serialize(s)))
            .Where(s => s is not null)
            .Cast<DnsServer4Ray>()
            .ToList();

        var hasBootstrapServer = dnsServers.Any(s =>
            s.address == bootstrapDns
            && s.domains?.Contains("full:dns-direct.example") == true
            && s.domains?.Contains("full:dns-remote.example") == true);
        await hasBootstrapServer.Should().BeTrue();
    }

    [Test]
    public async Task GenerateClientConfigContent_DnsFallback_LastRuleDirect_ShouldUseDirectDnsServers()
    {
        var config = CoreConfigTestFactory.CreateConfig(ECoreType.Xray);
        config.SimpleDNSItem.DirectDNS = "1.1.1.1";
        config.SimpleDNSItem.RemoteDNS = "9.9.9.9";
        CoreConfigTestFactory.BindAppManagerConfig(config);

        var node = CoreConfigTestFactory.CreateVmessNode(ECoreType.Xray, "n-main", "main");
        var context = CoreConfigTestFactory.CreateContext(config, node, ECoreType.Xray) with
        {
            RoutingItem = new RoutingItem
            {
                Id = "r-direct-final",
                Remarks = "direct-final",
                RuleSet = JsonUtils.Serialize(new List<RulesItem>
                {
                    new()
                    {
                        Enabled = true,
                        RuleType = ERuleType.Routing,
                        OutboundTag = Global.DirectTag,
                        Ip = ["0.0.0.0/0"],
                        Port = "0-65535",
                        Network = "tcp,udp",
                    }
                }),
                DomainStrategy = Global.AsIs,
                DomainStrategy4Singbox = string.Empty,
            }
        };

        var result = new CoreConfigV2rayService(context).GenerateClientConfigContent();

        await result.Success.Should().BeTrue();
        var cfg = JsonUtils.Deserialize<V2rayConfig>(result.Data!.ToString())!;
        var dns = JsonUtils.Deserialize<Dns4Ray>(JsonUtils.Serialize(cfg.dns))!;
        var dnsServers = dns.servers
            .Select(s => JsonUtils.Deserialize<DnsServer4Ray>(JsonUtils.Serialize(s)))
            .Where(s => s is not null)
            .Cast<DnsServer4Ray>()
            .ToList();

        var hasDirectFallback = dnsServers.Any(s =>
            (s.tag ?? string.Empty).StartsWith(Global.DirectDnsTag, StringComparison.Ordinal)
            && s.address == "1.1.1.1");
        await hasDirectFallback.Should().BeTrue();

        var hasRemoteFallback = dnsServers.Any(s => s.address == "9.9.9.9");
        await hasRemoteFallback.Should().BeFalse();
    }

    [Test]
    public async Task GenerateClientConfigContent_DirectExpectedIPs_NonMatchingRegion_ShouldNotApplyExpectedIPs()
    {
        var config = CoreConfigTestFactory.CreateConfigWithDirectExpectedIPs(ECoreType.Xray, "192.168.0.0/16,geoip:cn");
        CoreConfigTestFactory.BindAppManagerConfig(config);

        var node = CoreConfigTestFactory.CreateVmessNode(ECoreType.Xray, "n-main", "main");
        var context = CoreConfigTestFactory.CreateContext(config, node, ECoreType.Xray) with
        {
            RoutingItem = new RoutingItem
            {
                Id = "r-dns-direct-unmatched",
                Remarks = "dns-direct-unmatched",
                RuleSet = JsonUtils.Serialize(new List<RulesItem>
                {
                    new()
                    {
                        Enabled = true,
                        RuleType = ERuleType.DNS,
                        OutboundTag = Global.DirectTag,
                        Domain = ["geosite:us"],
                    }
                }),
                DomainStrategy = Global.AsIs,
                DomainStrategy4Singbox = string.Empty,
            }
        };

        var result = new CoreConfigV2rayService(context).GenerateClientConfigContent();

        await result.Success.Should().BeTrue();
        var cfg = JsonUtils.Deserialize<V2rayConfig>(result.Data!.ToString())!;
        var dns = JsonUtils.Deserialize<Dns4Ray>(JsonUtils.Serialize(cfg.dns))!;
        var dnsServers = dns.servers
            .Select(s => JsonUtils.Deserialize<DnsServer4Ray>(JsonUtils.Serialize(s)))
            .Where(s => s is not null)
            .Cast<DnsServer4Ray>()
            .ToList();

        var hasExpectedIPs = dnsServers.Any(s =>
            s.expectedIPs?.Contains("192.168.0.0/16") == true
            || s.expectedIPs?.Contains("geoip:cn") == true);
        await hasExpectedIPs.Should().BeFalse();
    }

    [Test]
    [Arguments("geosite:cn")]
    [Arguments("geosite:geolocation-cn")]
    [Arguments("geosite:tld-cn")]
    public async Task GenerateClientConfigContent_DirectExpectedIPs_RegionVariant_ShouldApplyExpectedIPs(string domainTag)
    {
        var config = CoreConfigTestFactory.CreateConfigWithDirectExpectedIPs(ECoreType.Xray, "192.168.0.0/16,geoip:cn");
        CoreConfigTestFactory.BindAppManagerConfig(config);

        var node = CoreConfigTestFactory.CreateVmessNode(ECoreType.Xray, "n-main", "main");
        var context = CoreConfigTestFactory.CreateContext(config, node, ECoreType.Xray) with
        {
            RoutingItem = new RoutingItem
            {
                Id = "r-dns-direct-variant",
                Remarks = "dns-direct-variant",
                RuleSet = JsonUtils.Serialize(new List<RulesItem>
                {
                    new()
                    {
                        Enabled = true, RuleType = ERuleType.DNS, OutboundTag = Global.DirectTag, Domain = [domainTag],
                    }
                }),
                DomainStrategy = Global.AsIs,
                DomainStrategy4Singbox = string.Empty,
            }
        };

        var result = new CoreConfigV2rayService(context).GenerateClientConfigContent();

        await result.Success.Should().BeTrue();
        var cfg = JsonUtils.Deserialize<V2rayConfig>(result.Data!.ToString())!;
        var dns = JsonUtils.Deserialize<Dns4Ray>(JsonUtils.Serialize(cfg.dns))!;
        var dnsServers = dns.servers
            .Select(s => JsonUtils.Deserialize<DnsServer4Ray>(JsonUtils.Serialize(s)))
            .Where(s => s is not null)
            .Cast<DnsServer4Ray>()
            .ToList();

        var hasExpectedServer = dnsServers.Any(s =>
            (s.tag ?? string.Empty).StartsWith(Global.DirectDnsTag, StringComparison.Ordinal)
            && s.domains?.Contains(domainTag) == true
            && s.expectedIPs?.Contains("192.168.0.0/16") == true
            && s.expectedIPs?.Contains("geoip:cn") == true);
        await hasExpectedServer.Should().BeTrue();
    }

    [Test]
    public async Task GenerateClientConfigContent_Hosts_ShouldPopulateDnsHosts()
    {
        var config = CoreConfigTestFactory.CreateConfig(ECoreType.Xray);
        config.SimpleDNSItem.Hosts = "resolver.example 1.1.1.1";
        CoreConfigTestFactory.BindAppManagerConfig(config);

        var node = CoreConfigTestFactory.CreateVmessNode(ECoreType.Xray, "n-main", "main");
        var context = CoreConfigTestFactory.CreateContext(config, node, ECoreType.Xray);

        var result = new CoreConfigV2rayService(context).GenerateClientConfigContent();

        await result.Success.Should().BeTrue();
        var cfg = JsonUtils.Deserialize<V2rayConfig>(result.Data!.ToString())!;
        var dns = JsonUtils.Deserialize<Dns4Ray>(JsonUtils.Serialize(cfg.dns))!;

        await dns.hosts.Should().NotBeNull();
        await dns.hosts!.Should().ContainKey("resolver.example");
        await JsonUtils.Serialize(dns.hosts!["resolver.example"]).Should().Contain("1.1.1.1");
    }

    [Test]
    public async Task GenerateClientConfigContent_RawDnsEnabled_ShouldUseCustomDnsConfig()
    {
        var config = CoreConfigTestFactory.CreateConfig(ECoreType.Xray);
        CoreConfigTestFactory.BindAppManagerConfig(config);

        var node = CoreConfigTestFactory.CreateVmessNode(ECoreType.Xray, "n-main", "main");
        var context = CoreConfigTestFactory.CreateContext(config, node, ECoreType.Xray) with
        {
            RawDnsItem = new DNSItem
            {
                Id = "dns-raw-1",
                Remarks = "raw",
                Enabled = true,
                CoreType = ECoreType.Xray,
                NormalDNS = "{\"servers\":[\"8.8.8.8\"],\"hosts\":{\"raw.example\":\"1.1.1.1\"}}",
                DomainStrategy4Freedom = "UseIPv4",
            }
        };

        var result = new CoreConfigV2rayService(context).GenerateClientConfigContent();

        await result.Success.Should().BeTrue();
        var cfg = JsonUtils.Deserialize<V2rayConfig>(result.Data!.ToString())!;
        var dns = JsonUtils.Deserialize<Dns4Ray>(JsonUtils.Serialize(cfg.dns))!;

        await JsonUtils.Serialize(dns.servers).Should().Contain("8.8.8.8");
        await dns.hosts.Should().NotBeNull();
        await dns.hosts!.Should().ContainKey("raw.example");
        await JsonUtils.Serialize(dns.hosts!["raw.example"]).Should().Contain("1.1.1.1");

        var directOutbound = cfg.outbounds.FirstOrDefault(o => o.tag == Global.DirectTag && o.protocol == "freedom");
        await directOutbound.Should().NotBeNull();
        await directOutbound!.streamSettings.sockopt!.domainStrategy.Should().BeEqualTo("UseIPv4");
    }

    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task GenerateClientConfigContent_Tun_ShouldRouteIPv6IntoTunnel(bool enableIPv6Address)
    {
        var config = CoreConfigTestFactory.CreateConfigWithTun(ECoreType.Xray, enableIPv6Address);
        CoreConfigTestFactory.BindAppManagerConfig(config);

        var node = CoreConfigTestFactory.CreateVmessNode(ECoreType.Xray, "n-main", "main");
        var context = CoreConfigTestFactory.CreateContext(config, node, ECoreType.Xray);

        var result = new CoreConfigV2rayService(context).GenerateClientConfigContent();

        await result.Success.Should().BeTrue();
        var cfg = JsonUtils.Deserialize<V2rayConfig>(result.Data!.ToString())!;
        var tunInbound = cfg.inbounds.FirstOrDefault(i => i.protocol == "tun");

        await tunInbound.Should().NotBeNull();
        await tunInbound!.settings.autoSystemRoutingTable.Should().Contain("0.0.0.0/0");
        await tunInbound.settings.autoSystemRoutingTable.Should().Contain("::/0");

        // EnableIPv6Address governs the interface address only, never the routing table.
        await tunInbound.settings.gateway.Should().HaveCount(enableIPv6Address ? 2 : 1);
    }

    [Test]
    public async Task GenerateClientConfigContent_Tun_ShouldSkipIPv6RouteWithoutGlobalIPv6()
    {
        // A host without a global IPv6 address has no IPv6 traffic that could bypass the tunnel,
        // while ::/0 would pull IPv6 attempts into a tunnel they cannot leave.
        var config = CoreConfigTestFactory.CreateConfigWithTun(ECoreType.Xray, enableIPv6Address: false);
        CoreConfigTestFactory.BindAppManagerConfig(config);

        var node = CoreConfigTestFactory.CreateVmessNode(ECoreType.Xray, "n-main", "main");
        var context = CoreConfigTestFactory.CreateContext(config, node, ECoreType.Xray, hasGlobalIPv6Address: false);

        var result = new CoreConfigV2rayService(context).GenerateClientConfigContent();

        await result.Success.Should().BeTrue();
        var cfg = JsonUtils.Deserialize<V2rayConfig>(result.Data!.ToString())!;
        var tunInbound = cfg.inbounds.FirstOrDefault(i => i.protocol == "tun");

        await tunInbound.Should().NotBeNull();
        await tunInbound!.settings.autoSystemRoutingTable.Should().Contain("0.0.0.0/0");
        var ipv6Routes = tunInbound.settings.autoSystemRoutingTable!.Where(x => x.Contains(':')).ToList();
        await ipv6Routes.Should().BeEmpty();
    }

    [Test]
    public async Task GenerateClientConfigContent_Tun_ShouldRouteIPv6WhenEnabledWithoutGlobalIPv6()
    {
        // Hosts behind NAT66 hold only ULA addresses, so EnableIPv6Address must still route ::/0.
        var config = CoreConfigTestFactory.CreateConfigWithTun(ECoreType.Xray, enableIPv6Address: true);
        CoreConfigTestFactory.BindAppManagerConfig(config);

        var node = CoreConfigTestFactory.CreateVmessNode(ECoreType.Xray, "n-main", "main");
        var context = CoreConfigTestFactory.CreateContext(config, node, ECoreType.Xray, hasGlobalIPv6Address: false);

        var result = new CoreConfigV2rayService(context).GenerateClientConfigContent();

        await result.Success.Should().BeTrue();
        var cfg = JsonUtils.Deserialize<V2rayConfig>(result.Data!.ToString())!;
        var tunInbound = cfg.inbounds.FirstOrDefault(i => i.protocol == "tun");

        await tunInbound.Should().NotBeNull();
        await tunInbound!.settings.autoSystemRoutingTable.Should().Contain("::/0");
    }

    [Test]
    public async Task GenerateClientConfigContent_TunRouteExcludeAddress_ShouldSkipIPv6RangesWithoutGlobalIPv6()
    {
        var config = CoreConfigTestFactory.CreateConfigWithTunRouteExcludeAddress(ECoreType.Xray);
        config.TunModeItem.EnableIPv6Address = false;
        CoreConfigTestFactory.BindAppManagerConfig(config);

        var node = CoreConfigTestFactory.CreateVmessNode(ECoreType.Xray, "n-main", "main");
        var context = CoreConfigTestFactory.CreateContext(config, node, ECoreType.Xray, hasGlobalIPv6Address: false);

        var result = new CoreConfigV2rayService(context).GenerateClientConfigContent();

        await result.Success.Should().BeTrue();
        var cfg = JsonUtils.Deserialize<V2rayConfig>(result.Data!.ToString())!;
        var tunInbound = cfg.inbounds.FirstOrDefault(i => i.protocol == "tun");

        await tunInbound.Should().NotBeNull();
        await tunInbound!.settings.autoSystemRoutingTable.Should().NotBeEmpty();
        var ipv6Routes = tunInbound.settings.autoSystemRoutingTable!.Where(x => x.Contains(':')).ToList();
        await ipv6Routes.Should().BeEmpty();
    }

    [Test]
    public async Task GenerateClientConfigContent_TunRouteExcludeAddress_ShouldIncludeIPv6Ranges()
    {
        var config = CoreConfigTestFactory.CreateConfigWithTunRouteExcludeAddress(ECoreType.Xray);
        config.TunModeItem.EnableIPv6Address = false;
        CoreConfigTestFactory.BindAppManagerConfig(config);

        var node = CoreConfigTestFactory.CreateVmessNode(ECoreType.Xray, "n-main", "main");
        var context = CoreConfigTestFactory.CreateContext(config, node, ECoreType.Xray);

        var result = new CoreConfigV2rayService(context).GenerateClientConfigContent();

        await result.Success.Should().BeTrue();
        var cfg = JsonUtils.Deserialize<V2rayConfig>(result.Data!.ToString())!;
        var tunInbound = cfg.inbounds.FirstOrDefault(i => i.protocol == "tun");

        await tunInbound.Should().NotBeNull();
        await tunInbound!.settings.autoSystemRoutingTable.Should().Contain(x => x.Contains(':'));
    }

    [Test]
    public async Task GenerateClientConfigContent_TunRouteExcludeAddress()
    {
        var config = CoreConfigTestFactory.CreateConfigWithTunRouteExcludeAddress(ECoreType.Xray);
        CoreConfigTestFactory.BindAppManagerConfig(config);

        var node = CoreConfigTestFactory.CreateVmessNode(ECoreType.Xray, "n-main", "main");
        var context = CoreConfigTestFactory.CreateContext(config, node, ECoreType.Xray);

        var result = new CoreConfigV2rayService(context).GenerateClientConfigContent();

        await result.Success.Should().BeTrue();

        var cfg = JsonUtils.Deserialize<V2rayConfig>(result.Data!.ToString())!;
        var tunInbound = cfg.inbounds.FirstOrDefault(i => i.protocol == "tun");

        await tunInbound.Should().NotBeNull();

        await tunInbound!.settings.autoSystemRoutingTable.Should().NotContain("0.0.0.0/0");
        await tunInbound!.settings.autoSystemRoutingTable.Should().Contain("10.0.0.0/32");
        await tunInbound!.settings.autoSystemRoutingTable.Should().Contain("10.0.0.2/31");
    }

    [Test]
    public async Task GenerateClientConfigContent_CustomOutbound_ShouldReplaceWithUserCustomOutboundJson()
    {
        var config = CoreConfigTestFactory.CreateConfig(ECoreType.Xray);
        CoreConfigTestFactory.BindAppManagerConfig(config);

        var customNode = CoreConfigTestFactory.CreateCustomOutboundNode(ECoreType.Xray, "n-custom", "custom-xray");
        var customJsonContent = """
        {
          "protocol": "shadowsocks",
          "settings": {
            "servers": [
              {
                "address": "1.2.3.4",
                "port": 8388,
                "method": "aes-128-gcm",
                "password": "custom_password"
              }
            ]
          }
        }
        """;

        var context = CoreConfigTestFactory.CreateContext(config, customNode, ECoreType.Xray);
        context.CustomOutboundContent[customNode.IndexId] = customJsonContent;

        var result = new CoreConfigV2rayService(context).GenerateClientConfigContent();

        await result.Success.Should().BeTrue().Because($"ret msg: {result.Msg}");
        await result.Data.Should().NotBeNull();

        var cfg = JsonUtils.Deserialize<V2rayConfig>(result.Data!.ToString());
        await cfg.Should().NotBeNull();
        var proxyOutbound = cfg!.outbounds.FirstOrDefault(o => o.tag == Global.ProxyTag);
        await proxyOutbound.Should().NotBeNull();
        await proxyOutbound!.protocol.Should().BeEqualTo("shadowsocks");
    }

    [Test]
    [NotInParallel]
    public async Task LoadConfig_FreshInstall_ShouldProvideWorkingOutOfTheBoxDefaults()
    {
        var configPath = Utils.GetConfigPath(Global.ConfigFileName);
        var backupPath = configPath + $".bak.{Guid.NewGuid():N}";
        var hadExisting = File.Exists(configPath);
        if (hadExisting)
        {
            File.Move(configPath, backupPath, true);
        }

        try
        {
            var defaultInItem = new InItem();
            await defaultInItem.UdpEnabled.Should().BeTrue();
            await defaultInItem.RouteOnly.Should().BeTrue();

            var config = ConfigHandler.LoadConfig();
            await config.Should().NotBeNull();
            await config!.ConfigSchemaVersion.Should().BeEqualTo(Global.CurrentConfigSchemaVersion);
            await config.SystemProxyItem.SysProxyType.Should().BeEqualTo(ESysProxyType.ForcedChange);
            await config.RoutingBasicItem.DomainStrategy.Should().BeEqualTo(Global.AsIs);
            await config.Inbound.First().UdpEnabled.Should().BeTrue();
            await config.Inbound.First().RouteOnly.Should().BeTrue();
            await config.Inbound.First().DestOverride.Should().Contain("fakedns");
            await config.Inbound.First().DestOverride.Should().Contain("http");
            await config.Inbound.First().DestOverride.Should().Contain("tls");
            await config.TunModeItem.EnableLegacyProtect.Should().BeFalse();
            await config.TunModeItem.Mtu.Should().BeEqualTo(1500);
            await config.TunModeItem.IcmpRouting.Should().BeEqualTo(Global.TunIcmpRoutingPolicies.First());

            var dns = config.SimpleDNSItem;
            await dns.UseSystemHosts.Should().BeEqualTo(true);
            await dns.AddCommonHosts.Should().BeEqualTo(true);
            await dns.ParallelQuery.Should().BeEqualTo(true);
            await dns.ServeStale.Should().BeEqualTo(true);
            await dns.EnableHappyEyeballs.Should().BeEqualTo(false);
            await dns.FakeIP.Should().BeEqualTo(true);
            await dns.GlobalFakeIp.Should().BeEqualTo(false);
            await dns.Strategy4Freedom.Should().BeEqualTo("UseIPv4v6");
            await dns.Strategy4Proxy.Should().BeEqualTo(Global.AsIs);
            await dns.Strategy4ProxyDial.Should().BeEqualTo("UseIPv4v6");
            await dns.DirectDNS.Should().BeEqualTo("223.5.5.5,119.29.29.29");
            await dns.RemoteDNS.Should().Contain("https://1.1.1.1/dns-query");
            await dns.RemoteDNS.Should().NotContain("cloudflare-dns.com");
            await dns.BootstrapDNS.Should().BeEqualTo("223.5.5.5");
            await dns.FakeIPRange.Should().BeEqualTo("198.18.0.0/15");

            // Legacy v1.3.x config (ConfigSchemaVersion=0) must migrate once to AsIs + Smart Split FakeDNS
            // while preserving user's selected server, TUN/SysProxy toggles (including EnableLegacyProtect),
            // and explicit Inbound preferences.
            Directory.CreateDirectory(Path.GetDirectoryName(configPath)!);
            await File.WriteAllTextAsync(configPath, """
                {
                  "IndexId": "user-node-123",
                  "Inbound": [{"LocalPort": 10808, "DestOverride": ["http", "tls"]}],
                  "SystemProxyItem": {"SysProxyType": 1},
                  "RoutingBasicItem": {"DomainStrategy": "IPIfNonMatch"},
                  "TunModeItem": {"EnableTun": true, "EnableLegacyProtect": true, "Mtu": 0, "IcmpRouting": ""},
                  "CheckUpdateItem": {"SelectedCoreTypes": ["v2rayN", "Xray", "GeoFiles"]},
                  "SimpleDNSItem": {
                    "DirectDNS": "",
                    "RemoteDNS": "   ",
                    "BootstrapDNS": "",
                    "FakeIP": false,
                    "GlobalFakeIp": true,
                    "FakeIPRange": "11.0.0.0/8",
                    "Strategy4Freedom": "AsIs",
                    "Strategy4Proxy": "UseIPv4v6",
                    "Strategy4ProxyDial": "AsIs",
                    "EnableHappyEyeballs": true
                  }
                }
                """);
            var upgraded = ConfigHandler.LoadConfig();
            await upgraded.Should().NotBeNull();
            await upgraded!.ConfigSchemaVersion.Should().BeEqualTo(Global.CurrentConfigSchemaVersion);
            await upgraded.IndexId.Should().BeEqualTo("user-node-123");
            await upgraded.TunModeItem.EnableTun.Should().BeTrue();
            await upgraded.TunModeItem.EnableLegacyProtect.Should().BeTrue();
            await upgraded.SystemProxyItem.SysProxyType.Should().BeEqualTo(ESysProxyType.ForcedChange);
            await upgraded.RoutingBasicItem.DomainStrategy.Should().BeEqualTo(Global.AsIs);
            await upgraded.Inbound.First().UdpEnabled.Should().BeTrue();
            await upgraded.Inbound.First().RouteOnly.Should().BeTrue();
            await upgraded.Inbound.First().DestOverride.Should().Contain("fakedns");
            await upgraded.TunModeItem.Mtu.Should().BeEqualTo(1500);
            await upgraded.TunModeItem.IcmpRouting.Should().BeEqualTo(Global.TunIcmpRoutingPolicies.First());
            await upgraded.SimpleDNSItem.FakeIP.Should().BeEqualTo(true);
            await upgraded.SimpleDNSItem.GlobalFakeIp.Should().BeEqualTo(false);
            await upgraded.SimpleDNSItem.FakeIPRange.Should().BeEqualTo("198.18.0.0/15");
            await upgraded.SimpleDNSItem.Strategy4Freedom.Should().BeEqualTo("UseIPv4v6");
            await upgraded.SimpleDNSItem.Strategy4Proxy.Should().BeEqualTo(Global.AsIs);
            await upgraded.SimpleDNSItem.Strategy4ProxyDial.Should().BeEqualTo("UseIPv4v6");
            await upgraded.SimpleDNSItem.EnableHappyEyeballs.Should().BeEqualTo(false);
            await upgraded.SimpleDNSItem.DirectDNS.Should().BeEqualTo(Global.DomainDirectDNSAddress.First());
            await upgraded.SimpleDNSItem.RemoteDNS.Should().BeEqualTo(Global.DomainRemoteDNSAddress.First());
            await upgraded.SimpleDNSItem.BootstrapDNS.Should().BeEqualTo(Global.DomainPureIPDNSAddress.First());
            await upgraded.CheckUpdateItem.SelectedCoreTypes.Should().NotContain("v2rayN");
            await upgraded.CheckUpdateItem.SelectedCoreTypes.Should().NotContain("Xray");
            await upgraded.CheckUpdateItem.SelectedCoreTypes.Should().Contain("GeoFiles");

            // Schema v2 -> v3 upgrades AsIs Strategy4ProxyDial/Strategy4Freedom to UseIPv4v6
            // while preserving intentional user customizations (FakeIP=false, UseIPv4, IPOnDemand, EnableLegacyProtect=true).
            await File.WriteAllTextAsync(configPath, """
                {
                  "ConfigSchemaVersion": 2,
                  "RoutingBasicItem": {"DomainStrategy": "IPOnDemand"},
                  "TunModeItem": {"EnableLegacyProtect": true},
                  "SimpleDNSItem": {"FakeIP": false, "Strategy4Freedom": "UseIPv4", "Strategy4ProxyDial": "AsIs"}
                }
                """);
            var v2Custom = ConfigHandler.LoadConfig();
            await v2Custom.Should().NotBeNull();
            await v2Custom!.ConfigSchemaVersion.Should().BeEqualTo(Global.CurrentConfigSchemaVersion);
            await v2Custom.RoutingBasicItem.DomainStrategy.Should().BeEqualTo(Global.IPOnDemand);
            await v2Custom.TunModeItem.EnableLegacyProtect.Should().BeTrue();
            await v2Custom.SimpleDNSItem.FakeIP.Should().BeEqualTo(false);
            await v2Custom.SimpleDNSItem.Strategy4Freedom.Should().BeEqualTo("UseIPv4");
            await v2Custom.SimpleDNSItem.Strategy4ProxyDial.Should().BeEqualTo("UseIPv4v6");

            // Explicit user opt-out (UdpEnabled=false, RouteOnly=false) and empty Inbound array must both behave soundly.
            await File.WriteAllTextAsync(configPath, """{"Inbound":[{"LocalPort":10808,"UdpEnabled":false,"RouteOnly":false}]}""");
            var explicitOptOut = ConfigHandler.LoadConfig();
            await explicitOptOut.Should().NotBeNull();
            await explicitOptOut!.Inbound.First().UdpEnabled.Should().BeFalse();
            await explicitOptOut.Inbound.First().RouteOnly.Should().BeFalse();

            await File.WriteAllTextAsync(configPath, """{"Inbound":[]}""");
            var emptyInbound = ConfigHandler.LoadConfig();
            await emptyInbound.Should().NotBeNull();
            await emptyInbound!.Inbound.Should().HaveCount(1);
            await emptyInbound.Inbound.First().LocalPort.Should().BeEqualTo(10808);
            await emptyInbound.Inbound.First().UdpEnabled.Should().BeTrue();
            await emptyInbound.Inbound.First().RouteOnly.Should().BeTrue();

            // Even if an upgraded config still had EnableLegacyProtect=true, missing sing-box falls back to native Xray TUN.
            config.TunModeItem.EnableTun = true;
            config.TunModeItem.EnableLegacyProtect = true;
            if (!CoreInfoManager.Instance.CoreExecExists(ECoreType.sing_box))
            {
                var node = CoreConfigTestFactory.CreateVmessNode(ECoreType.Xray, "n-tun", "tun-check");
                var preSocks = ConfigHandler.GetPreSocksItem(config, node, ECoreType.Xray);
                await preSocks.Should().BeNull();
            }
        }
        finally
        {
            if (File.Exists(configPath))
            {
                File.Delete(configPath);
            }
            if (hadExisting && File.Exists(backupPath))
            {
                File.Move(backupPath, configPath, true);
            }
        }
    }

    [Test]
    public async Task GenerateClientConfigContent_ZeroTunMtuAndEmptySimpleDns_ShouldFallbackTo1500AndBuiltinDns()
    {
        var xrayCfg = CoreConfigTestFactory.CreateConfig(ECoreType.Xray);
        xrayCfg.TunModeItem.EnableTun = true;
        xrayCfg.TunModeItem.Mtu = 0;
        xrayCfg.SimpleDNSItem.DirectDNS = "";
        xrayCfg.SimpleDNSItem.RemoteDNS = "   ";
        xrayCfg.SimpleDNSItem.BootstrapDNS = "";
        xrayCfg.SimpleDNSItem.FakeIP = true;
        xrayCfg.SimpleDNSItem.FakeIPRange = "";
        CoreConfigTestFactory.BindAppManagerConfig(xrayCfg);
        var xrayNode = CoreConfigTestFactory.CreateVmessNode(ECoreType.Xray, "n-mtu-xray", "mtu-xray");
        var xrayCtx = CoreConfigTestFactory.CreateContext(xrayCfg, xrayNode, ECoreType.Xray) with
        {
            IsTunEnabled = true,
            ProtectDomainList = ["full:example.com"],
            RoutingItem = new RoutingItem
            {
                Id = "r-empty-dns-xray",
                Remarks = "empty-dns-xray",
                RuleSet = JsonUtils.Serialize(new List<RulesItem>
                {
                    new()
                    {
                        Enabled = true,
                        OutboundTag = Global.DirectTag,
                        Domain = ["domain:baidu.com", "#trailing-comment"],
                    },
                    new()
                    {
                        Enabled = true,
                        OutboundTag = Global.ProxyTag,
                        Domain = ["#only-comment"],
                    }
                })
            }
        };

        var xrayRes = new CoreConfigV2rayService(xrayCtx).GenerateClientConfigContent();
        await xrayRes.Success.Should().BeTrue();
        var v2rayOut = JsonUtils.Deserialize<V2rayConfig>(xrayRes.Data!.ToString())!;
        var xrayTun = v2rayOut.inbounds.FirstOrDefault(i => i.protocol == "tun");
        await xrayTun.Should().NotBeNull();
        await xrayTun!.settings.MTU.Should().BeEqualTo(1500);
        await v2rayOut.fakedns.Should().NotBeNull();
        var xrayDns = JsonUtils.Deserialize<Dns4Ray>(JsonUtils.Serialize(v2rayOut.dns))!;
        var xrayDnsJson = JsonUtils.Serialize(xrayDns.servers);
        await xrayDnsJson.Should().NotContain("223.5.5.5,119.29.29.29");
        await xrayDnsJson.Should().NotContain("dns-query,https://");
        await xrayDns.servers.Any(s => s?.ToString() == "https://1.1.1.1/dns-query").Should().BeTrue();
        await xrayDns.servers.Any(s => s?.ToString() == "https://dns.google/dns-query").Should().BeTrue();
        await xrayDns.servers.Any(s => s?.ToString() == "1.1.1.1").Should().BeTrue();
        var xrayServerObjs = xrayDns.servers
            .Select(s => s is JsonElement { ValueKind: JsonValueKind.Object } je
                ? JsonUtils.Deserialize<DnsServer4Ray>(je.GetRawText())
                : null)
            .Where(s => s is not null)
            .Cast<DnsServer4Ray>()
            .ToList();
        await xrayServerObjs.Should().Contain(s =>
            s.address == "223.5.5.5"
            && s.domains != null
            && s.domains.Contains("full:dns.google"));
        await xrayServerObjs.Should().Contain(s =>
            s.address == "223.5.5.5"
            && s.domains != null
            && s.domains.Contains("full:dns.msftncsi.com"));
        await xrayServerObjs.Should().Contain(s =>
            s.address == "223.5.5.5"
            && s.domains != null
            && s.domains.Contains("domain:baidu.com"));
        // Trailing `#comment` must not drop the rule via ArgumentOutOfRangeException, and comment-only domains must not emit empty domain rules.
        await v2rayOut.routing.rules.Should().Contain(r => r.domain != null && r.domain.Contains("domain:baidu.com") && r.outboundTag == Global.DirectTag);
        await v2rayOut.routing.rules.Any(r => r.domain is { Count: 0 }).Should().BeFalse();

        var repoRoot = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "..", "..", ".."));
        var xrayBin = Path.Combine(repoRoot, "dist", "xray-qfast-linux-amd64");
        if (OperatingSystem.IsLinux() && File.Exists(xrayBin))
        {
            var tmpCfg = Path.Combine(Path.GetTempPath(), $"v2rayn-empty-dns-verify-{Guid.NewGuid():N}.json");
            try
            {
                await File.WriteAllTextAsync(tmpCfg, xrayRes.Data!.ToString());
                var psi = new System.Diagnostics.ProcessStartInfo(xrayBin)
                {
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    UseShellExecute = false,
                };
                psi.ArgumentList.Add("run");
                psi.ArgumentList.Add("-test");
                psi.ArgumentList.Add("-c");
                psi.ArgumentList.Add(tmpCfg);
                using var proc = System.Diagnostics.Process.Start(psi)!;
                var stdout = await proc.StandardOutput.ReadToEndAsync();
                var stderr = await proc.StandardError.ReadToEndAsync();
                await proc.WaitForExitAsync();
                await proc.ExitCode.Should().BeEqualTo(0).Because($"xray test -c failed on empty SimpleDNS fallback: {stdout} {stderr}");
            }
            finally
            {
                if (File.Exists(tmpCfg))
                {
                    File.Delete(tmpCfg);
                }
            }
        }

        // Null SimpleDnsItem in CoreConfigContext must also fall back cleanly without NRE, and Singbox hosts must not mutate Global.PredefinedHosts.
        var predefinedCountBefore = Global.PredefinedHosts.Count;
        var nullDnsXrayRes = new CoreConfigV2rayService(xrayCtx with { SimpleDnsItem = null! }).GenerateClientConfigContent();
        await nullDnsXrayRes.Success.Should().BeTrue();
        var nullDnsXrayOut = JsonUtils.Deserialize<V2rayConfig>(nullDnsXrayRes.Data!.ToString())!;
        await (nullDnsXrayOut.dns is not null).Should().BeTrue();

        var sboxCfg = CoreConfigTestFactory.CreateConfig(ECoreType.sing_box);
        sboxCfg.TunModeItem.EnableTun = true;
        sboxCfg.TunModeItem.Mtu = 0;
        sboxCfg.SimpleDNSItem.DirectDNS = "";
        sboxCfg.SimpleDNSItem.RemoteDNS = "   ";
        sboxCfg.SimpleDNSItem.BootstrapDNS = "";
        sboxCfg.SimpleDNSItem.FakeIP = true;
        sboxCfg.SimpleDNSItem.FakeIPRange = "";
        sboxCfg.SimpleDNSItem.AddCommonHosts = true;
        sboxCfg.SimpleDNSItem.UseSystemHosts = true;
        sboxCfg.SimpleDNSItem.Hosts = "custom-host.invalid 198.51.100.42";
        CoreConfigTestFactory.BindAppManagerConfig(sboxCfg);
        var sboxNode = CoreConfigTestFactory.CreateSocksNode(ECoreType.sing_box, "n-mtu-sbox", "mtu-sbox");
        var sboxCtx = CoreConfigTestFactory.CreateContext(sboxCfg, sboxNode, ECoreType.sing_box) with { IsTunEnabled = true };

        var sboxRes = new CoreConfigSingboxService(sboxCtx).GenerateClientConfigContent();
        await sboxRes.Success.Should().BeTrue();
        var sboxOut = JsonUtils.Deserialize<SingboxConfig>(sboxRes.Data!.ToString())!;
        var sboxTun = sboxOut.inbounds.FirstOrDefault(i => i.type == "tun");
        await sboxTun.Should().NotBeNull();
        await sboxTun!.mtu.Should().BeEqualTo(1500);
        await sboxOut.dns.servers.Should().Contain(s => s.tag == Global.SingboxDirectDNSTag);
        await sboxOut.dns.servers.Should().Contain(s => s.tag == Global.SingboxRemoteDNSTag);
        await sboxOut.dns.servers.Should().Contain(s => s.tag == Global.SingboxLocalDNSTag && !string.IsNullOrEmpty(s.server));
        await sboxOut.dns.servers.Should().Contain(s => s.tag == Global.SingboxFakeDNSTag && s.inet4_range == Global.FakeIPRanges.First());
        await Global.PredefinedHosts.ContainsKey("custom-host.invalid").Should().BeFalse();
        await Global.PredefinedHosts.Count.Should().BeEqualTo(predefinedCountBefore);

        var nullDnsSboxRes = new CoreConfigSingboxService(sboxCtx with { SimpleDnsItem = null! }).GenerateClientConfigContent();
        await nullDnsSboxRes.Success.Should().BeTrue();
        var nullDnsSboxOut = JsonUtils.Deserialize<SingboxConfig>(nullDnsSboxRes.Data!.ToString())!;
        await (nullDnsSboxOut.dns is not null).Should().BeTrue();
    }

    [Test]
    [Arguments(Global.ProxyTag)]
    [Arguments(Global.DirectTag)]
    public async Task GenerateClientConfigContent_DnsRoutingRules_ShouldPrecedeCatchAllPortRules(string catchAllOutbound)
    {
        var config = CoreConfigTestFactory.CreateConfig(ECoreType.Xray);
        config.RoutingBasicItem.DomainStrategy = Global.IPIfNonMatch;
        config.SimpleDNSItem = ConfigHandler.InitBuiltinSimpleDNS();
        config.SimpleDNSItem.RemoteDNS = "https://dns-remote.example/dns-query";
        CoreConfigTestFactory.BindAppManagerConfig(config);

        var node = CoreConfigTestFactory.CreateVmessNode(ECoreType.Xray, "n-main", "main");
        var context = CoreConfigTestFactory.CreateContext(config, node, ECoreType.Xray) with
        {
            RoutingItem = new RoutingItem
            {
                Id = $"r-catchall-{catchAllOutbound}",
                Remarks = catchAllOutbound,
                RuleSet = JsonUtils.Serialize(new List<RulesItem>
                {
                    new()
                    {
                        Enabled = true,
                        Port = "0-65535",
                        OutboundTag = catchAllOutbound,
                    }
                })
            }
        };

        var result = new CoreConfigV2rayService(context).GenerateClientConfigContent();
        await result.Success.Should().BeTrue();

        var cfg = JsonUtils.Deserialize<V2rayConfig>(result.Data!.ToString())!;
        var dns = JsonUtils.Deserialize<Dns4Ray>(JsonUtils.Serialize(cfg.dns))!;
        var dnsServers = dns.servers
            .Select(s => JsonUtils.Deserialize<DnsServer4Ray>(JsonUtils.Serialize(s)))
            .Where(s => s is not null)
            .Cast<DnsServer4Ray>()
            .ToList();

        // BootstrapDNS must carry a direct-dns-* tag so resolving DoH server hostnames never deadlocks via proxy.
        var bootstrapTaggedDirect = dnsServers.Any(s =>
            s.address == "223.5.5.5"
            && s.domains?.Contains("full:dns-remote.example") == true
            && (s.tag ?? string.Empty).StartsWith(Global.DirectDnsTag, StringComparison.Ordinal));
        await bootstrapTaggedDirect.Should().BeTrue();

        var directDnsIdx = cfg.routing.rules.FindIndex(r =>
            r.outboundTag == Global.DirectTag
            && r.inboundTag?.Any(t => t.StartsWith(Global.DirectDnsTag, StringComparison.Ordinal)) == true);
        var dnsModuleIdx = cfg.routing.rules.FindIndex(r =>
            r.inboundTag?.Contains(Global.DnsTag) == true);
        var catchAllIdx = cfg.routing.rules.FindIndex(r => r.port == "0-65535");

        await (directDnsIdx >= 0).Should().BeTrue();
        await (dnsModuleIdx >= 0).Should().BeTrue();
        await (catchAllIdx >= 0).Should().BeTrue();
        await (directDnsIdx < catchAllIdx).Should().BeTrue();
        await (dnsModuleIdx < catchAllIdx).Should().BeTrue();
    }

    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task GenerateClientConfigContent_FreshDefaultsWithQFast_ShouldConfigureSplitDnsAndTunMtu(bool enableTun)
    {
        var config = CoreConfigTestFactory.CreateConfig(ECoreType.Xray);
        config.RoutingBasicItem.DomainStrategy = Global.AsIs;
        config.Inbound.First().RouteOnly = true;
        config.SimpleDNSItem = ConfigHandler.InitBuiltinSimpleDNS();
        config.HappyEyeballs4RayItem = new HappyEyeballs4RayItem
        {
            TryDelayMs = 250,
            PrioritizeIPv6 = false,
            Interleave = 1,
            MaxConcurrentTry = 4,
        };
        config.TunModeItem = new TunModeItem
        {
            EnableTun = enableTun,
            Mtu = 1500,
            IcmpRouting = Global.TunIcmpRoutingPolicies.First(),
            EnableLegacyProtect = false,
        };
        CoreConfigTestFactory.BindAppManagerConfig(config);

        var qfastNode = new ProfileItem
        {
            IndexId = "n-qfast",
            ConfigType = EConfigType.QFast,
            CoreType = ECoreType.Xray,
            Remarks = "QFast-HK",
            Address = "qfast-hk.example.com",
            Port = 38443,
            Password = "test-qfast-psk",
            Network = "qfast",
        };
        var context = CoreConfigTestFactory.CreateContext(config, qfastNode, ECoreType.Xray) with
        {
            IsTunEnabled = enableTun,
            RoutingItem = new RoutingItem
            {
                Id = "r-white",
                Remarks = "V4-绕过大陆(Whitelist)",
                RuleSet = EmbedUtils.GetEmbedText(Global.CustomRoutingFileName + "white"),
                DomainStrategy = string.Empty,
                DomainStrategy4Singbox = string.Empty,
            },
            SimpleDnsItem = config.SimpleDNSItem,
            ProtectDomainList = ["full:qfast-hk.example.com"],
        };

        var result = new CoreConfigV2rayService(context).GenerateClientConfigContent();
        await result.Success.Should().BeTrue().Because($"ret msg: {result.Msg}");

        var cfg = JsonUtils.Deserialize<V2rayConfig>(result.Data!.ToString())!;
        await cfg.routing.domainStrategy.Should().BeEqualTo(Global.AsIs);

        // Proxied target domains stay AsIs (0-RTT remote DNS), while proxy server dialing and
        // freedom direct domains use Xray's cached direct-dns (UseIPv4v6) to avoid system DNS loops.
        var proxyOb = cfg.outbounds.FirstOrDefault(o => o.tag == Global.ProxyTag);
        var directOb = cfg.outbounds.FirstOrDefault(o => o.tag == Global.DirectTag);
        await proxyOb.Should().NotBeNull();
        await proxyOb!.protocol.Should().BeEqualTo("qfast");
        await (proxyOb.targetStrategy is null or Global.AsIs).Should().BeTrue();
        await proxyOb.streamSettings?.sockopt?.domainStrategy.Should().BeEqualTo("UseIPv4v6");
        await directOb?.streamSettings?.sockopt?.domainStrategy.Should().BeEqualTo("UseIPv4v6");

        // Smart Split FakeDNS: 198.18.0.0/15 with clamped poolSize, bare "fakedns" ahead of remoteDNS fallback,
        // and socks inbound sniffing includes "fakedns" for simultaneous System Proxy + TUN operation.
        await cfg.fakedns.Should().NotBeNull();
        await cfg.fakedns!.ipPool.Should().BeEqualTo("198.18.0.0/15");
        await cfg.fakedns.poolSize.Should().BeEqualTo(65535);
        var socksInbound = cfg.inbounds.FirstOrDefault(i => i.tag == EInboundProtocol.socks.ToString());
        await socksInbound.Should().NotBeNull();
        await socksInbound!.sniffing.destOverride.Should().Contain("fakedns");

        var dnsParsed = JsonUtils.Deserialize<Dns4Ray>(JsonUtils.Serialize(cfg.dns))!;
        var bareFakeIdx = dnsParsed.servers.FindIndex(s => s?.ToString() == "fakedns");
        var remoteDohIdx = dnsParsed.servers.FindIndex(s => s?.ToString() == "https://1.1.1.1/dns-query");
        await (bareFakeIdx >= 0).Should().BeTrue();
        await (remoteDohIdx > bareFakeIdx).Should().BeTrue();

        // Direct/protect DNS server groups must share one direct-dns tag per group (same Xray PolicyID)
        // and mark finalQuery=true on the last server so CN/protect domains never leak into FakeDNS or remote DoH.
        var parsedDnsObjs = dnsParsed.servers
            .Where(s => s is not null && s.ToString()!.TrimStart().StartsWith('{'))
            .Select(s => JsonUtils.Deserialize<DnsServer4Ray>(JsonUtils.Serialize(s)))
            .Where(s => s is not null)
            .Cast<DnsServer4Ray>()
            .ToList();
        var protectServers = parsedDnsObjs.Where(s => s.domains?.Contains("full:qfast-hk.example.com") == true).ToList();
        await protectServers.Should().HaveCount(2);
        await protectServers[0].tag.Should().BeEqualTo(protectServers[1].tag);
        await protectServers[1].finalQuery.Should().BeEqualTo(true);

        var cnServers = parsedDnsObjs.Where(s => s.domains?.Contains("geosite:cn") == true).ToList();
        await cnServers.Should().HaveCount(2);
        await cnServers[0].tag.Should().BeEqualTo(cnServers[1].tag);
        await cnServers[1].finalQuery.Should().BeEqualTo(true);

        var fakeDomainServers = parsedDnsObjs.Where(s => s.address == "fakedns").ToList();
        await fakeDomainServers.All(s => s.finalQuery != true).Should().BeTrue();

        // Disabling FakeIP must cleanly strip "fakedns" from inbound destOverride so Xray never errors on missing FakeDNSEngine.
        config.SimpleDNSItem.FakeIP = false;
        var noFakeRes = new CoreConfigV2rayService(context).GenerateClientConfigContent();
        await noFakeRes.Success.Should().BeTrue();
        var noFakeCfg = JsonUtils.Deserialize<V2rayConfig>(noFakeRes.Data!.ToString())!;
        await noFakeCfg.fakedns.Should().BeNull();
        await noFakeCfg.inbounds.All(i => i.sniffing?.destOverride?.Contains("fakedns") != true).Should().BeTrue();
        config.SimpleDNSItem.FakeIP = true;

        // Enabling TCP TLS fragment globally must not attach a bogus finalmask onto security="none" QFast outbound.
        config.CoreBasicItem.EnableFragment = true;
        var fragResult = new CoreConfigV2rayService(context).GenerateClientConfigContent();
        await fragResult.Success.Should().BeTrue();
        var fragCfg = JsonUtils.Deserialize<V2rayConfig>(fragResult.Data!.ToString())!;
        var fragProxyOb = fragCfg.outbounds.First(o => o.tag == Global.ProxyTag);
        await fragProxyOb.streamSettings?.finalmask.Should().BeNull();
        config.CoreBasicItem.EnableFragment = false;

        if (enableTun)
        {
            var tunInbound = cfg.inbounds.FirstOrDefault(i => i.protocol == "tun");
            await tunInbound.Should().NotBeNull();
            await tunInbound!.settings.MTU.Should().BeEqualTo(1500);
            await tunInbound.settings.dns.Should().Contain("172.18.0.2");
            await tunInbound.settings.dns.Should().NotContain("1.1.1.1");
            await tunInbound.sniffing.destOverride.Should().Contain("fakedns");

            // Anti-self-loop rules: Xray's own PID ("self/") and TUN's own local IP (/32) must be blocked
            // before TUN port-53 or sibling process rules, and "self/" must never be routed to dns/direct.
            var selfBlockIdx = cfg.routing.rules.FindIndex(r =>
                r.inboundTag?.Contains("tun") == true
                && r.process?.Contains("self/") == true
                && r.outboundTag == Global.BlockTag);
            var tunSelfIpBlockIdx = cfg.routing.rules.FindIndex(r =>
                r.inboundTag?.Contains("tun") == true
                && r.ip?.Contains("172.18.0.1/32") == true
                && r.outboundTag == Global.BlockTag);
            var tunPort53Idx = cfg.routing.rules.FindIndex(r =>
                r.inboundTag?.Contains("tun") == true
                && r.port == "53"
                && r.outboundTag == Global.DnsOutboundTag);

            await (selfBlockIdx >= 0).Should().BeTrue();
            await (tunSelfIpBlockIdx >= 0).Should().BeTrue();
            await (tunPort53Idx > selfBlockIdx).Should().BeTrue();
            await (tunPort53Idx > tunSelfIpBlockIdx).Should().BeTrue();
            await cfg.routing.rules.Any(r =>
                r.process?.Contains("self/") == true
                && r.outboundTag is Global.DnsOutboundTag or Global.DirectTag).Should().BeFalse();
        }

        // When the Linux Xray binary and geo cache exist in workspace, validate all 3 built-in routing presets via `xray test -c`.
        var repoRoot = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "..", "..", ".."));
        var xrayBin = Environment.GetEnvironmentVariable("V2RAYN_TEST_XRAY_BIN");
        if (string.IsNullOrWhiteSpace(xrayBin))
        {
            xrayBin = Path.Combine(repoRoot, "dist", "xray-qfast-linux-amd64");
        }
        var geoDir = Path.Combine(repoRoot, "work", "geo-cache");
        if (OperatingSystem.IsLinux() && File.Exists(xrayBin) && File.Exists(Path.Combine(geoDir, "geoip.dat")) && File.Exists(Path.Combine(geoDir, "geosite.dat")))
        {
            foreach (var preset in new[] { "white", "black", "global" })
            {
                var presetCtx = context with
                {
                    RoutingItem = new RoutingItem
                    {
                        Id = $"r-{preset}",
                        Remarks = preset,
                        RuleSet = EmbedUtils.GetEmbedText(Global.CustomRoutingFileName + preset),
                        DomainStrategy = string.Empty,
                        DomainStrategy4Singbox = string.Empty,
                    }
                };
                var presetRes = new CoreConfigV2rayService(presetCtx).GenerateClientConfigContent();
                await presetRes.Success.Should().BeTrue();

                var tmpCfg = Path.Combine(Path.GetTempPath(), $"v2rayn-xray-verify-{preset}-{enableTun}-{Guid.NewGuid():N}.json");
                try
                {
                    await File.WriteAllTextAsync(tmpCfg, presetRes.Data!.ToString());
                    var psi = new System.Diagnostics.ProcessStartInfo(xrayBin)
                    {
                        RedirectStandardOutput = true,
                        RedirectStandardError = true,
                        UseShellExecute = false,
                    };
                    psi.ArgumentList.Add("run");
                    psi.ArgumentList.Add("-test");
                    psi.ArgumentList.Add("-c");
                    psi.ArgumentList.Add(tmpCfg);
                    psi.Environment["XRAY_LOCATION_ASSET"] = geoDir;

                    using var proc = System.Diagnostics.Process.Start(psi)!;
                    var stdout = await proc.StandardOutput.ReadToEndAsync();
                    var stderr = await proc.StandardError.ReadToEndAsync();
                    await proc.WaitForExitAsync();
                    await proc.ExitCode.Should().BeEqualTo(0).Because($"xray test -c failed for preset={preset} tun={enableTun}: {stdout} {stderr}");
                }
                finally
                {
                    if (File.Exists(tmpCfg))
                    {
                        File.Delete(tmpCfg);
                    }
                }
            }
        }
    }

    [Test]
    public async Task TryDeriveTunDnsPeer_ShouldComputeValidSubnetPeerAndRejectInvalidCidrs()
    {
        await CoreConfigV2rayService.TryDeriveTunDnsPeer("172.18.0.1/30", out var p1).Should().BeTrue();
        await p1.Should().BeEqualTo("172.18.0.2");

        await CoreConfigV2rayService.TryDeriveTunDnsPeer("172.18.0.2/30", out var p2).Should().BeTrue();
        await p2.Should().BeEqualTo("172.18.0.1");

        await CoreConfigV2rayService.TryDeriveTunDnsPeer("10.0.0.1/24", out var p3).Should().BeTrue();
        await p3.Should().BeEqualTo("10.0.0.2");

        await CoreConfigV2rayService.TryDeriveTunDnsPeer("172.18.0.1/31", out _).Should().BeFalse();
        await CoreConfigV2rayService.TryDeriveTunDnsPeer("172.18.0.0/30", out _).Should().BeFalse();
        await CoreConfigV2rayService.TryDeriveTunDnsPeer("255.255.255.255/30", out _).Should().BeFalse();
        await CoreConfigV2rayService.TryDeriveTunDnsPeer("fc00::172:18:0:1/126", out _).Should().BeFalse();
        await CoreConfigV2rayService.TryDeriveTunDnsPeer("", out _).Should().BeFalse();
    }
}
