namespace VpnGuard;

public sealed class GuardOptions
{
    public const string Section = "VpnGuard";

    /// <summary>Namen der Windows-VPN-Verbindung(en). Ist eine davon verbunden, wird freigegeben.</summary>
    public List<string> VpnConnectionNames { get; set; } = new();

    /// <summary>VPN-Gateways (IP, CIDR oder Hostname). Im gesperrten Zustand bleiben nur diese erreichbar.</summary>
    public List<string> VpnGateways { get; set; } = new();

    /// <summary>true: Auch bei verbundenem VPN wird erst freigegeben, wenn der Probe-Host (durch den Tunnel) antwortet.</summary>
    public bool VpnRequiresProbe { get; set; }

    public ProbeOptions Probe { get; set; } = new();

    /// <summary>DHCP (v4/v6) und ICMPv6 (Neighbor Discovery) im gesperrten Zustand erlauben.</summary>
    public bool AllowDhcp { get; set; } = true;

    /// <summary>DNS (Port 53) im gesperrten Zustand erlauben. Nötig, wenn Gateways als Hostname konfiguriert sind.</summary>
    public bool AllowDns { get; set; } = true;

    /// <summary>Weitere im gesperrten Zustand erlaubte Ziele (IP, CIDR oder Hostname), z. B. CRL-Server.</summary>
    public List<string> AdditionalAllowed { get; set; } = new();

    /// <summary>Zyklische Neubewertung zusätzlich zu den Netzwerk-Events.</summary>
    public int RecheckSeconds { get; set; } = 30;

    /// <summary>true: Beim Stoppen des Dienstes wird die Sperre aufgehoben. Standard: Sperre bleibt (fail-closed).</summary>
    public bool UnlockOnStop { get; set; }
}

public sealed class ProbeOptions
{
    /// <summary>Hostname für SNI und Zertifikatsprüfung.</summary>
    public string Host { get; set; } = "";

    /// <summary>Optional: feste IP, zu der verbunden wird (umgeht DNS).</summary>
    public string Address { get; set; } = "";

    public int Port { get; set; } = 443;

    /// <summary>
    /// SHA-256-Fingerprints (Hex) des Serverzertifikats oder einer ausstellenden CA.
    /// Leer: normale Validierung gegen den Zertifikatsspeicher des Rechners inkl. Hostname.
    /// </summary>
    public List<string> PinnedSha256 { get; set; } = new();

    public int TimeoutSeconds { get; set; } = 3;

    /// <summary>Versuche, bevor ein bisher freier Rechner gesperrt wird (vermeidet Flattern).</summary>
    public int Retries { get; set; } = 3;
}
