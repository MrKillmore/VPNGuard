using System.Net;
using System.Net.NetworkInformation;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;

namespace VpnGuard;

/// <summary>Erkennung von VPN und Firmennetz sowie Aufbau der Sperr-Regeln.</summary>
internal sealed class NetworkState
{
    private readonly GuardOptions _options;
    private readonly ILogger _log;
    private readonly string _cacheFile;
    private Dictionary<string, string[]> _dnsCache;

    public NetworkState(GuardOptions options, ILogger log)
    {
        _options = options;
        _log = log;
        string dir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "VpnGuard");
        _cacheFile = Path.Combine(dir, "dns-cache.json");
        _dnsCache = LoadCache();
    }

    /// <summary>true, wenn eine der konfigurierten VPN-Verbindungen aktiv ist.</summary>
    public bool IsVpnUp()
    {
        if (_options.VpnConnectionNames.Count == 0) return false;
        foreach (NetworkInterface nic in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (nic.OperationalStatus != OperationalStatus.Up) continue;
            if (_options.VpnConnectionNames.Any(n => string.Equals(n, nic.Name, StringComparison.OrdinalIgnoreCase)))
                return true;
        }
        return false;
    }

    /// <summary>TLS-Handshake zum Probe-Host; Erfolg nur bei gültigem bzw. gepinntem Zertifikat.</summary>
    public async Task<bool> ProbeAsync(CancellationToken ct)
    {
        ProbeOptions probe = _options.Probe;
        string target = !string.IsNullOrWhiteSpace(probe.Address) ? probe.Address : probe.Host;
        if (string.IsNullOrWhiteSpace(target)) return false;
        string sniHost = !string.IsNullOrWhiteSpace(probe.Host) ? probe.Host : target;

        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(TimeSpan.FromSeconds(Math.Max(1, probe.TimeoutSeconds)));
        try
        {
            using var tcp = new TcpClient();
            await tcp.ConnectAsync(target, probe.Port, cts.Token);
            using var ssl = new SslStream(tcp.GetStream(), false, ValidateCertificate);
            await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
            {
                TargetHost = sniHost,
                CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
            }, cts.Token);
            return true;
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
        {
            _log.LogDebug("Probe {Target}:{Port} fehlgeschlagen: {Message}", target, probe.Port, ex.Message);
            return false;
        }
    }

    private bool ValidateCertificate(object sender, X509Certificate? cert, X509Chain? chain, SslPolicyErrors errors)
    {
        if (cert is null) return false;

        var pins = _options.Probe.PinnedSha256
            .Select(NormalizeHex)
            .Where(p => p.Length > 0)
            .ToHashSet(StringComparer.OrdinalIgnoreCase);

        // Ohne Pinning: normale Validierung (Kette gegen Maschinenspeicher + Hostname).
        if (pins.Count == 0) return errors == SslPolicyErrors.None;

        if (pins.Contains(Sha256Hex(cert.GetRawCertData()))) return true;
        if (chain is not null)
        {
            foreach (X509ChainElement element in chain.ChainElements)
                if (pins.Contains(Sha256Hex(element.Certificate.RawData))) return true;
        }
        return false;
    }

    private static string Sha256Hex(byte[] data) => Convert.ToHexString(SHA256.HashData(data));

    private static string NormalizeHex(string s) =>
        new string(s.Where(Uri.IsHexDigit).ToArray());

    /// <summary>Regelsatz für den gesperrten Zustand.</summary>
    public List<FwRule> BuildLockRules()
    {
        var rules = new List<FwRule>
        {
            new("Block IPv4", V6: false, Block: true),
            new("Block IPv6", V6: true, Block: true),
            new("Loopback IPv4", V6: false, Block: false, Loopback: true),
            new("Loopback IPv6", V6: true, Block: false, Loopback: true),
        };

        if (_options.AllowDhcp)
        {
            rules.Add(new("DHCP", V6: false, Block: false, Protocol: 17, RemotePort: 67));
            rules.Add(new("DHCPv6", V6: true, Block: false, Protocol: 17, RemotePort: 547));
            rules.Add(new("ICMPv6", V6: true, Block: false, Protocol: 58));
        }

        if (_options.AllowDns)
        {
            foreach (bool v6 in new[] { false, true })
            {
                rules.Add(new("DNS/UDP", v6, Block: false, Protocol: 17, RemotePort: 53));
                rules.Add(new("DNS/TCP", v6, Block: false, Protocol: 6, RemotePort: 53));
            }
        }

        int gatewayCount = 0;
        foreach (string entry in _options.VpnGateways)
        {
            foreach ((IPAddress address, int prefix) in Resolve(entry))
            {
                rules.Add(new($"VPN-Gateway {entry}", IsV6(address), Block: false, Address: address, Prefix: prefix));
                gatewayCount++;
            }
        }
        if (gatewayCount == 0)
            _log.LogWarning("Kein VPN-Gateway auflösbar. Im gesperrten Zustand ist kein VPN-Aufbau möglich, bis die Auflösung gelingt.");

        foreach (string entry in _options.AdditionalAllowed)
        {
            foreach ((IPAddress address, int prefix) in Resolve(entry))
                rules.Add(new($"Erlaubt {entry}", IsV6(address), Block: false, Address: address, Prefix: prefix));
        }

        // Probe-Ziel nur auf dem Probe-Port freigeben.
        ProbeOptions probe = _options.Probe;
        string probeTarget = !string.IsNullOrWhiteSpace(probe.Address) ? probe.Address : probe.Host;
        if (!string.IsNullOrWhiteSpace(probeTarget))
        {
            foreach ((IPAddress address, int prefix) in Resolve(probeTarget))
                rules.Add(new($"Probe {probeTarget}", IsV6(address), Block: false, Protocol: 6,
                    RemotePort: (ushort)probe.Port, Address: address, Prefix: prefix));
        }

        return rules
            .GroupBy(Signature)
            .Select(g => g.First())
            .Take(WfpManager.MaxFilters)
            .ToList();
    }

    public static string Signature(FwRule r) =>
        $"{(r.V6 ? 6 : 4)}|{(r.Block ? "B" : "P")}|{r.Protocol}|{r.RemotePort}|{r.Address}/{r.Prefix}|{r.Loopback}";

    private static bool IsV6(IPAddress a) => a.AddressFamily == AddressFamily.InterNetworkV6;

    /// <summary>IP, CIDR oder Hostname. Hostnamen werden aufgelöst; bei Fehlschlag gilt der letzte bekannte Stand.</summary>
    private IEnumerable<(IPAddress Address, int Prefix)> Resolve(string entry)
    {
        entry = entry.Trim();
        if (entry.Length == 0) return Array.Empty<(IPAddress, int)>();

        int slash = entry.IndexOf('/');
        if (slash > 0
            && IPAddress.TryParse(entry[..slash], out IPAddress? network)
            && int.TryParse(entry[(slash + 1)..], out int prefix))
        {
            return new[] { (network, prefix) };
        }

        if (IPAddress.TryParse(entry, out IPAddress? ip))
            return new[] { (ip, FullPrefix(ip)) };

        IPAddress[] addresses;
        try
        {
            addresses = Dns.GetHostAddresses(entry)
                .Where(a => a.AddressFamily is AddressFamily.InterNetwork or AddressFamily.InterNetworkV6)
                .ToArray();
        }
        catch (Exception ex)
        {
            _log.LogDebug("DNS-Auflösung für {Host} fehlgeschlagen: {Message}", entry, ex.Message);
            addresses = Array.Empty<IPAddress>();
        }

        if (addresses.Length > 0)
        {
            string[] asText = addresses.Select(a => a.ToString()).OrderBy(s => s, StringComparer.Ordinal).ToArray();
            if (!_dnsCache.TryGetValue(entry, out string[]? old) || !old.SequenceEqual(asText))
            {
                _dnsCache[entry] = asText;
                SaveCache();
            }
        }
        else if (_dnsCache.TryGetValue(entry, out string[]? cached))
        {
            addresses = cached
                .Select(s => IPAddress.TryParse(s, out IPAddress? a) ? a : null)
                .Where(a => a is not null)
                .Select(a => a!)
                .ToArray();
        }

        return addresses.Select(a => (a, FullPrefix(a))).ToArray();
    }

    private static int FullPrefix(IPAddress a) => IsV6(a) ? 128 : 32;

    private Dictionary<string, string[]> LoadCache()
    {
        try
        {
            if (File.Exists(_cacheFile))
            {
                var data = JsonSerializer.Deserialize<Dictionary<string, string[]>>(File.ReadAllText(_cacheFile));
                if (data is not null) return new Dictionary<string, string[]>(data, StringComparer.OrdinalIgnoreCase);
            }
        }
        catch (Exception ex)
        {
            _log.LogDebug("DNS-Cache nicht lesbar: {Message}", ex.Message);
        }
        return new Dictionary<string, string[]>(StringComparer.OrdinalIgnoreCase);
    }

    private void SaveCache()
    {
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(_cacheFile)!);
            File.WriteAllText(_cacheFile, JsonSerializer.Serialize(_dnsCache));
        }
        catch (Exception ex)
        {
            _log.LogDebug("DNS-Cache nicht schreibbar: {Message}", ex.Message);
        }
    }
}
