using Microsoft.Extensions.Options;

namespace VpnGuard;

/// <summary>
/// Zustandsautomat: frei bei aktivem VPN oder erkanntem Firmennetz, sonst gesperrt.
/// Reagiert auf Netzwerk-Events und prüft zusätzlich zyklisch.
/// </summary>
internal sealed class GuardWorker : BackgroundService
{
    private enum State { Unknown, Locked, Open }

    private readonly GuardOptions _options;
    private readonly ILogger<GuardWorker> _log;
    private readonly WfpManager _wfp = new();
    private readonly NetworkState _network;
    private readonly SemaphoreSlim _signal = new(0, 1);

    private State _state = State.Unknown;
    private string _appliedSignature = "";

    public GuardWorker(IOptions<GuardOptions> options, ILogger<GuardWorker> log)
    {
        _options = options.Value;
        _log = log;
        _network = new NetworkState(_options, log);
    }

    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        _log.LogInformation("VpnGuard gestartet. VPN: {Vpn}; Probe: {Host} ({Address}:{Port})",
            string.Join(", ", _options.VpnConnectionNames), _options.Probe.Host, _options.Probe.Address, _options.Probe.Port);

        using var events = new NetworkEvents(OnNetworkChanged, _log);
        try
        {
            while (!ct.IsCancellationRequested)
            {
                try
                {
                    await EvaluateAsync(ct);
                }
                catch (OperationCanceledException) when (ct.IsCancellationRequested)
                {
                    break;
                }
                catch (Exception ex)
                {
                    _log.LogError(ex, "Bewertung fehlgeschlagen, Rechner wird gesperrt.");
                    try { Lock("Fehler bei der Bewertung"); }
                    catch (Exception lockEx) { _log.LogCritical(lockEx, "Sperren fehlgeschlagen."); }
                }

                try
                {
                    // Events lösen sofort aus; der Takt fängt Ausfälle ohne Event ab (z. B. Verbindung bricht still weg).
                    if (await _signal.WaitAsync(TimeSpan.FromSeconds(Math.Max(5, _options.RecheckSeconds)), ct))
                    {
                        await Task.Delay(300, ct); // Entprellen: Events kommen in Schüben
                        while (_signal.CurrentCount > 0) await _signal.WaitAsync(ct);
                    }
                }
                catch (OperationCanceledException)
                {
                    break;
                }
            }
        }
        finally
        {
            if (_options.UnlockOnStop)
            {
                try
                {
                    _wfp.Unlock();
                    _log.LogInformation("Dienst gestoppt, Sperre aufgehoben (UnlockOnStop).");
                }
                catch (Exception ex)
                {
                    _log.LogError(ex, "Aufheben der Sperre beim Stoppen fehlgeschlagen.");
                }
            }
            else
            {
                _log.LogInformation("Dienst gestoppt, aktueller Zustand bleibt bestehen.");
            }
        }
    }

    private void OnNetworkChanged()
    {
        try { _signal.Release(); }
        catch (SemaphoreFullException) { /* bereits signalisiert */ }
    }

    private async Task EvaluateAsync(CancellationToken ct)
    {
        bool vpnUp = _network.IsVpnUp();
        if (vpnUp && !_options.VpnRequiresProbe)
        {
            Open("VPN-Verbindung aktiv");
            return;
        }

        // Unbekannt oder gesperrt: Sperre zuerst (neu) setzen, damit das Probe-Ziel freigegeben ist
        // und der Rechner beim Dienststart nicht offen ist, bevor die Prüfung durch ist.
        if (_state != State.Open)
            Lock("Kein VPN, Firmennetz noch nicht bestätigt");

        int attempts = _state == State.Open ? Math.Max(1, _options.Probe.Retries) : 1;
        bool probeOk = false;
        for (int i = 0; i < attempts && !probeOk; i++)
        {
            if (i > 0) await Task.Delay(1000, ct);
            probeOk = await _network.ProbeAsync(ct);
        }

        if (probeOk)
            Open(vpnUp ? "VPN aktiv und Firmennetz erreichbar" : "Firmennetz erkannt");
        else
            Lock(vpnUp ? "VPN aktiv, aber Firmennetz nicht erreichbar" : "Kein VPN und kein Firmennetz");
    }

    private void Lock(string reason)
    {
        List<FwRule> rules = _network.BuildLockRules();
        string signature = string.Join(";", rules.Select(NetworkState.Signature));
        if (_state == State.Locked && signature == _appliedSignature) return;

        _wfp.ApplyLock(rules);
        if (_state != State.Locked)
            _log.LogWarning("GESPERRT: {Reason} ({Count} Filter)", reason, rules.Count);
        else
            _log.LogInformation("Sperr-Regeln aktualisiert ({Count} Filter)", rules.Count);

        _state = State.Locked;
        _appliedSignature = signature;
    }

    private void Open(string reason)
    {
        if (_state == State.Open) return;
        _wfp.Unlock();
        _state = State.Open;
        _appliedSignature = "";
        _log.LogInformation("FREI: {Reason}", reason);
    }
}
