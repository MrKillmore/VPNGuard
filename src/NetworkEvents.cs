using System.ComponentModel;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;

namespace VpnGuard;

/// <summary>
/// Meldet Änderungen an Netzwerkschnittstellen, IP-Adressen und Routen direkt aus dem Windows-Netzwerk-Stack
/// (IP Helper API). Zusätzlich die .NET-Events für Adress- und Verfügbarkeitswechsel.
/// Die Callbacks laufen auf Threadpool-Threads und rufen nur <c>onChange</c> auf.
/// </summary>
internal sealed class NetworkEvents : IDisposable
{
    private const ushort AfUnspec = 0;

    private readonly Action _onChange;
    private readonly ILogger _log;
    private readonly List<IntPtr> _handles = new();

    // Die Delegates müssen so lange referenziert bleiben, wie Windows sie aufrufen kann.
    private readonly ChangeCallback _callback;

    public NetworkEvents(Action onChange, ILogger log)
    {
        _onChange = onChange;
        _log = log;
        _callback = (_, _, _) => _onChange();

        NetworkChange.NetworkAddressChanged += OnDotNetEvent;
        NetworkChange.NetworkAvailabilityChanged += OnDotNetEvent;

        Register("Schnittstellen", (out IntPtr h) => NotifyIpInterfaceChange(AfUnspec, _callback, IntPtr.Zero, false, out h));
        Register("IP-Adressen", (out IntPtr h) => NotifyUnicastIpAddressChange(AfUnspec, _callback, IntPtr.Zero, false, out h));
        Register("Routen", (out IntPtr h) => NotifyRouteChange2(AfUnspec, _callback, IntPtr.Zero, false, out h));
    }

    private delegate uint Registration(out IntPtr handle);

    private void Register(string name, Registration register)
    {
        uint rc = register(out IntPtr handle);
        if (rc == 0)
            _handles.Add(handle);
        else
            _log.LogWarning("Ereignis-Registrierung ({Name}) fehlgeschlagen: {Message}. Es gilt nur die zyklische Prüfung.",
                name, new Win32Exception((int)rc).Message);
    }

    private void OnDotNetEvent(object? sender, EventArgs e) => _onChange();

    public void Dispose()
    {
        NetworkChange.NetworkAddressChanged -= OnDotNetEvent;
        NetworkChange.NetworkAvailabilityChanged -= OnDotNetEvent;
        foreach (IntPtr handle in _handles) CancelMibChangeNotify2(handle);
        _handles.Clear();
    }

    private delegate void ChangeCallback(IntPtr callerContext, IntPtr row, uint notificationType);

    private const string Dll = "iphlpapi.dll";

    [DllImport(Dll)]
    private static extern uint NotifyIpInterfaceChange(ushort family, ChangeCallback callback, IntPtr context,
        [MarshalAs(UnmanagedType.U1)] bool initialNotification, out IntPtr handle);

    [DllImport(Dll)]
    private static extern uint NotifyUnicastIpAddressChange(ushort family, ChangeCallback callback, IntPtr context,
        [MarshalAs(UnmanagedType.U1)] bool initialNotification, out IntPtr handle);

    [DllImport(Dll)]
    private static extern uint NotifyRouteChange2(ushort family, ChangeCallback callback, IntPtr context,
        [MarshalAs(UnmanagedType.U1)] bool initialNotification, out IntPtr handle);

    [DllImport(Dll)]
    private static extern uint CancelMibChangeNotify2(IntPtr handle);
}
