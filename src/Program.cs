using System.Diagnostics;
using Microsoft.Extensions.Logging.Abstractions;
using VpnGuard;

const string ServiceName = "VpnGuard";

string command = args.Length > 0 ? args[0].TrimStart('-', '/').ToLowerInvariant() : "";

switch (command)
{
    case "install":
        return Install();
    case "uninstall":
        return Uninstall();
    case "unlock":
        new WfpManager().Unlock();
        Console.WriteLine("Sperre aufgehoben. Ein laufender Dienst sperrt bei der nächsten Prüfung ggf. erneut.");
        return 0;
    case "status":
        return await StatusAsync();
    case "help" or "?" or "h":
        Console.WriteLine("""
            VpnGuard - sperrt ausgehenden Verkehr, solange weder VPN noch Firmennetz aktiv ist.

              VpnGuard.exe install     Dienst registrieren (Autostart) und starten
              VpnGuard.exe uninstall   Dienst stoppen/entfernen und alle Filter löschen
              VpnGuard.exe status      Aktuellen Zustand anzeigen
              VpnGuard.exe unlock      Notfall: Sperre sofort aufheben
              VpnGuard.exe console     Im Vordergrund ausführen (Test)

            Alle Befehle benötigen Administratorrechte. Konfiguration: appsettings.json neben der EXE.
            """);
        return 0;
}

HostApplicationBuilder builder = Host.CreateApplicationBuilder(
    new HostApplicationBuilderSettings { Args = args, ContentRootPath = AppContext.BaseDirectory });
builder.Services.AddWindowsService(o => o.ServiceName = ServiceName);
builder.Services.Configure<GuardOptions>(builder.Configuration.GetSection(GuardOptions.Section));
builder.Services.AddHostedService<GuardWorker>();
builder.Build().Run();
return 0;

static int Install()
{
    string exe = Environment.ProcessPath ?? throw new InvalidOperationException("Pfad der EXE nicht ermittelbar.");
    int rc = Sc("create", ServiceName, "binPath=", $"\"{exe}\"", "start=", "auto", "DisplayName=", "VpnGuard VPN-Zwang");
    if (rc != 0) return rc;
    Sc("description", ServiceName, "Sperrt ausgehenden Netzwerkverkehr, solange weder VPN noch Firmennetz aktiv ist.");
    Sc("failure", ServiceName, "reset=", "86400", "actions=", "restart/5000/restart/5000/restart/60000");
    return Sc("start", ServiceName);
}

static int Uninstall()
{
    Sc("stop", ServiceName);
    Thread.Sleep(2000);
    Sc("delete", ServiceName);
    new WfpManager().RemoveAll();
    Console.WriteLine("Dienst entfernt, alle Filter gelöscht.");
    return 0;
}

static async Task<int> StatusAsync()
{
    HostApplicationBuilder b = Host.CreateApplicationBuilder(
        new HostApplicationBuilderSettings { ContentRootPath = AppContext.BaseDirectory });
    var options = new GuardOptions();
    b.Configuration.GetSection(GuardOptions.Section).Bind(options);

    var network = new NetworkState(options, NullLogger.Instance);
    Console.WriteLine($"Filter aktiv (gesperrt): {new WfpManager().IsLocked()}");
    Console.WriteLine($"VPN verbunden:           {network.IsVpnUp()}  [{string.Join(", ", options.VpnConnectionNames)}]");
    Console.WriteLine($"Firmennetz-Probe:        {await network.ProbeAsync(CancellationToken.None)}  [{options.Probe.Host} {options.Probe.Address}:{options.Probe.Port}]");
    return 0;
}

static int Sc(params string[] arguments)
{
    var psi = new ProcessStartInfo("sc.exe") { UseShellExecute = false };
    foreach (string a in arguments) psi.ArgumentList.Add(a);
    using Process p = Process.Start(psi)!;
    p.WaitForExit();
    return p.ExitCode;
}
