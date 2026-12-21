using System.ComponentModel;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;

namespace VpnGuard;

/// <summary>Eine Filterregel für ausgehende Verbindungen (ALE_AUTH_CONNECT).</summary>
internal sealed record FwRule(
    string Name,
    bool V6,
    bool Block,
    byte? Protocol = null,
    ushort? RemotePort = null,
    IPAddress? Address = null,
    int Prefix = 0,
    bool Loopback = false);

/// <summary>
/// Setzt die Sperre direkt in der Windows Filtering Platform, in einem eigenen Sublayer.
/// Dadurch unabhängig von Firewall-Profilen (NLA), lokalen Firewall-Regeln und GPO-Regel-Merging.
/// Die Filter sind persistent: Sie überleben Dienst-Absturz und Neustart (fail-closed).
/// </summary>
internal sealed class WfpManager
{
    public const int MaxFilters = 256;

    private static readonly Guid ProviderKey = new("6f1d2c3a-8b4e-4f5a-9c7d-1e2f3a4b5c01");
    private static readonly Guid SubLayerKey = new("6f1d2c3a-8b4e-4f5a-9c7d-1e2f3a4b5c02");

    private static Guid FilterKey(int index) =>
        new(0x6f1d2c3a, 0x8b4e, 0x4f5b, 0x9c, 0x7d, 0x1e, 0x2f, 0x3a, 0x4b, (byte)(index >> 8), (byte)index);

    /// <summary>Ersetzt atomar alle eigenen Filter durch die übergebenen Regeln.</summary>
    public void ApplyLock(IReadOnlyList<FwRule> rules)
    {
        if (rules.Count > MaxFilters)
            throw new InvalidOperationException($"Zu viele Regeln ({rules.Count}), Maximum ist {MaxFilters}.");

        using var engine = new Engine();
        engine.Transaction(() =>
        {
            EnsureProviderAndSubLayer(engine);
            DeleteAllFilters(engine);
            for (int i = 0; i < rules.Count; i++)
                AddFilter(engine, i, rules[i]);
        });
    }

    /// <summary>Entfernt alle eigenen Filter (Rechner ist frei).</summary>
    public void Unlock()
    {
        using var engine = new Engine();
        engine.Transaction(() => DeleteAllFilters(engine));
    }

    /// <summary>Entfernt Filter, Sublayer und Provider vollständig (Deinstallation).</summary>
    public void RemoveAll()
    {
        using var engine = new Engine();
        engine.Transaction(() =>
        {
            DeleteAllFilters(engine);
            var sub = SubLayerKey;
            Check(Native.FwpmSubLayerDeleteByKey0(engine.Handle, ref sub), Native.FWP_E_SUBLAYER_NOT_FOUND);
            var prov = ProviderKey;
            Check(Native.FwpmProviderDeleteByKey0(engine.Handle, ref prov), Native.FWP_E_PROVIDER_NOT_FOUND);
        });
    }

    /// <summary>true, wenn mindestens ein eigener Filter aktiv ist.</summary>
    public bool IsLocked()
    {
        using var engine = new Engine();
        for (int i = 0; i < MaxFilters; i++)
        {
            var key = FilterKey(i);
            uint rc = Native.FwpmFilterGetByKey0(engine.Handle, ref key, out IntPtr filter);
            if (rc == 0)
            {
                Native.FwpmFreeMemory0(ref filter);
                return true;
            }
        }
        return false;
    }

    private static void EnsureProviderAndSubLayer(Engine engine)
    {
        using var arena = new Arena();

        var provider = new Native.FWPM_PROVIDER0
        {
            providerKey = ProviderKey,
            name = arena.Str("VpnGuard"),
            description = arena.Str("VpnGuard VPN-Zwang"),
            flags = Native.FWPM_PROVIDER_FLAG_PERSISTENT,
        };
        Check(Native.FwpmProviderAdd0(engine.Handle, ref provider, IntPtr.Zero), Native.FWP_E_ALREADY_EXISTS);

        var subLayer = new Native.FWPM_SUBLAYER0
        {
            subLayerKey = SubLayerKey,
            name = arena.Str("VpnGuard"),
            description = arena.Str("VpnGuard VPN-Zwang"),
            flags = Native.FWPM_SUBLAYER_FLAG_PERSISTENT,
            providerKey = arena.Struct(ProviderKey),
            weight = 0xFFF0,
        };
        Check(Native.FwpmSubLayerAdd0(engine.Handle, ref subLayer, IntPtr.Zero), Native.FWP_E_ALREADY_EXISTS);
    }

    private static void DeleteAllFilters(Engine engine)
    {
        for (int i = 0; i < MaxFilters; i++)
        {
            var key = FilterKey(i);
            Check(Native.FwpmFilterDeleteByKey0(engine.Handle, ref key), Native.FWP_E_FILTER_NOT_FOUND);
        }
    }

    private static void AddFilter(Engine engine, int index, FwRule rule)
    {
        using var arena = new Arena();
        var conditions = new List<Native.FWPM_FILTER_CONDITION0>();

        if (rule.Loopback)
        {
            conditions.Add(new Native.FWPM_FILTER_CONDITION0
            {
                fieldKey = Native.FWPM_CONDITION_FLAGS,
                matchType = Native.FWP_MATCH_FLAGS_ALL_SET,
                value = new Native.FWP_VALUE0 { type = Native.FWP_UINT32, data = Native.FWP_CONDITION_FLAG_IS_LOOPBACK },
            });
        }

        if (rule.Protocol is byte protocol)
        {
            conditions.Add(new Native.FWPM_FILTER_CONDITION0
            {
                fieldKey = Native.FWPM_CONDITION_IP_PROTOCOL,
                matchType = Native.FWP_MATCH_EQUAL,
                value = new Native.FWP_VALUE0 { type = Native.FWP_UINT8, data = protocol },
            });
        }

        if (rule.RemotePort is ushort port)
        {
            conditions.Add(new Native.FWPM_FILTER_CONDITION0
            {
                fieldKey = Native.FWPM_CONDITION_IP_REMOTE_PORT,
                matchType = Native.FWP_MATCH_EQUAL,
                value = new Native.FWP_VALUE0 { type = Native.FWP_UINT16, data = port },
            });
        }

        if (rule.Address is IPAddress address)
        {
            byte[] bytes = address.GetAddressBytes();
            Native.FWP_VALUE0 value;
            if (!rule.V6)
            {
                uint addr = ((uint)bytes[0] << 24) | ((uint)bytes[1] << 16) | ((uint)bytes[2] << 8) | bytes[3];
                uint mask = rule.Prefix <= 0 ? 0u : uint.MaxValue << (32 - Math.Min(rule.Prefix, 32));
                IntPtr p = arena.Alloc(8);
                Marshal.WriteInt32(p, 0, unchecked((int)(addr & mask)));
                Marshal.WriteInt32(p, 4, unchecked((int)mask));
                value = new Native.FWP_VALUE0 { type = Native.FWP_V4_ADDR_MASK, data = unchecked((ulong)(long)p) };
            }
            else
            {
                IntPtr p = arena.Alloc(24);
                Marshal.Copy(bytes, 0, p, 16);
                Marshal.WriteByte(p, 16, (byte)Math.Clamp(rule.Prefix, 0, 128));
                value = new Native.FWP_VALUE0 { type = Native.FWP_V6_ADDR_MASK, data = unchecked((ulong)(long)p) };
            }

            conditions.Add(new Native.FWPM_FILTER_CONDITION0
            {
                fieldKey = Native.FWPM_CONDITION_IP_REMOTE_ADDRESS,
                matchType = Native.FWP_MATCH_EQUAL,
                value = value,
            });
        }

        IntPtr conditionArray = IntPtr.Zero;
        if (conditions.Count > 0)
        {
            int size = Marshal.SizeOf<Native.FWPM_FILTER_CONDITION0>();
            conditionArray = arena.Alloc(size * conditions.Count);
            for (int i = 0; i < conditions.Count; i++)
                Marshal.StructureToPtr(conditions[i], conditionArray + i * size, false);
        }

        var filter = new Native.FWPM_FILTER0
        {
            filterKey = FilterKey(index),
            name = arena.Str("VpnGuard: " + rule.Name),
            description = IntPtr.Zero,
            flags = Native.FWPM_FILTER_FLAG_PERSISTENT,
            providerKey = arena.Struct(ProviderKey),
            layerKey = rule.V6 ? Native.FWPM_LAYER_ALE_AUTH_CONNECT_V6 : Native.FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            subLayerKey = SubLayerKey,
            // Innerhalb des Sublayers gewinnt das höhere Gewicht: Ausnahmen (10) vor Block (1).
            weight = new Native.FWP_VALUE0 { type = Native.FWP_UINT8, data = rule.Block ? 1u : 10u },
            numFilterConditions = (uint)conditions.Count,
            filterCondition = conditionArray,
            action = new Native.FWPM_ACTION0
            {
                type = rule.Block ? Native.FWP_ACTION_BLOCK : Native.FWP_ACTION_PERMIT,
            },
        };

        uint rc = Native.FwpmFilterAdd0(engine.Handle, ref filter, IntPtr.Zero, out _);
        if (rc != 0)
            throw new Win32Exception(unchecked((int)rc), $"FwpmFilterAdd0 fehlgeschlagen für Regel '{rule.Name}' (0x{rc:X8}).");
    }

    private static void Check(uint rc, uint tolerated)
    {
        if (rc != 0 && rc != tolerated)
            throw new Win32Exception(unchecked((int)rc), $"WFP-Aufruf fehlgeschlagen (0x{rc:X8}).");
    }

    /// <summary>WFP-Engine-Sitzung (nicht dynamisch, damit Filter die Sitzung überleben).</summary>
    private sealed class Engine : IDisposable
    {
        public IntPtr Handle { get; }

        public Engine()
        {
            uint rc = Native.FwpmEngineOpen0(null, Native.RPC_C_AUTHN_WINNT, IntPtr.Zero, IntPtr.Zero, out IntPtr handle);
            if (rc != 0)
                throw new Win32Exception(unchecked((int)rc), $"FwpmEngineOpen0 fehlgeschlagen (0x{rc:X8}). Adminrechte nötig, Dienst BFE muss laufen.");
            Handle = handle;
        }

        public void Transaction(Action body)
        {
            Check(Native.FwpmTransactionBegin0(Handle, 0), 0);
            try
            {
                body();
                Check(Native.FwpmTransactionCommit0(Handle), 0);
            }
            catch
            {
                Native.FwpmTransactionAbort0(Handle);
                throw;
            }
        }

        public void Dispose() => Native.FwpmEngineClose0(Handle);
    }

    /// <summary>Sammelt unmanaged Speicher und gibt ihn gemeinsam frei.</summary>
    private sealed class Arena : IDisposable
    {
        private readonly List<IntPtr> _blocks = new();

        public IntPtr Alloc(int size)
        {
            IntPtr p = Marshal.AllocHGlobal(size);
            for (int i = 0; i < size; i++) Marshal.WriteByte(p, i, 0);
            _blocks.Add(p);
            return p;
        }

        public IntPtr Str(string s)
        {
            IntPtr p = Marshal.StringToHGlobalUni(s);
            _blocks.Add(p);
            return p;
        }

        public IntPtr Struct<T>(T value) where T : struct
        {
            IntPtr p = Alloc(Marshal.SizeOf<T>());
            Marshal.StructureToPtr(value, p, false);
            return p;
        }

        public void Dispose()
        {
            foreach (IntPtr p in _blocks) Marshal.FreeHGlobal(p);
            _blocks.Clear();
        }
    }

    private static class Native
    {
        public const uint RPC_C_AUTHN_WINNT = 10;

        public const uint FWPM_PROVIDER_FLAG_PERSISTENT = 0x1;
        public const uint FWPM_SUBLAYER_FLAG_PERSISTENT = 0x1;
        public const uint FWPM_FILTER_FLAG_PERSISTENT = 0x1;

        public const uint FWP_ACTION_BLOCK = 0x1001;
        public const uint FWP_ACTION_PERMIT = 0x1002;

        public const uint FWP_MATCH_EQUAL = 0;
        public const uint FWP_MATCH_FLAGS_ALL_SET = 6;

        public const uint FWP_UINT8 = 1;
        public const uint FWP_UINT16 = 2;
        public const uint FWP_UINT32 = 3;
        public const uint FWP_V4_ADDR_MASK = 0x100;
        public const uint FWP_V6_ADDR_MASK = 0x101;

        public const uint FWP_CONDITION_FLAG_IS_LOOPBACK = 0x1;

        public const uint FWP_E_FILTER_NOT_FOUND = 0x80320003;
        public const uint FWP_E_PROVIDER_NOT_FOUND = 0x80320005;
        public const uint FWP_E_SUBLAYER_NOT_FOUND = 0x80320007;
        public const uint FWP_E_ALREADY_EXISTS = 0x80320009;

        public static readonly Guid FWPM_LAYER_ALE_AUTH_CONNECT_V4 = new("c38d57d1-05a7-4c33-904f-7fbceee60e82");
        public static readonly Guid FWPM_LAYER_ALE_AUTH_CONNECT_V6 = new("4a72393b-319f-44bc-84c3-ba54dcb3b6b4");

        public static readonly Guid FWPM_CONDITION_IP_REMOTE_ADDRESS = new("b235ae9a-1d64-49b8-a44c-5ff3d9095045");
        public static readonly Guid FWPM_CONDITION_IP_REMOTE_PORT = new("c35a604d-d22b-4e1a-91b4-68f674ee674b");
        public static readonly Guid FWPM_CONDITION_IP_PROTOCOL = new("3971ef2b-623e-4f9a-8cb1-6e79b806b9a7");
        public static readonly Guid FWPM_CONDITION_FLAGS = new("632ce23b-5167-435c-86d7-e903684aa80c");

        // FWP_VALUE0 / FWP_CONDITION_VALUE0: UINT32 type + Union (x64: 16 Bytes, Union bei Offset 8).
        [StructLayout(LayoutKind.Explicit, Size = 16)]
        public struct FWP_VALUE0
        {
            [FieldOffset(0)] public uint type;
            [FieldOffset(8)] public ulong data; // Inline-Wert (little endian) oder Zeiger
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct FWPM_PROVIDER0
        {
            public Guid providerKey;
            public IntPtr name;
            public IntPtr description;
            public uint flags;
            public uint providerDataSize;
            public IntPtr providerData;
            public IntPtr serviceName;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct FWPM_SUBLAYER0
        {
            public Guid subLayerKey;
            public IntPtr name;
            public IntPtr description;
            public uint flags;
            public IntPtr providerKey;
            public uint providerDataSize;
            public IntPtr providerData;
            public ushort weight;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct FWPM_FILTER_CONDITION0
        {
            public Guid fieldKey;
            public uint matchType;
            public FWP_VALUE0 value;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct FWPM_ACTION0
        {
            public uint type;
            public Guid filterType;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct FWPM_FILTER0
        {
            public Guid filterKey;
            public IntPtr name;
            public IntPtr description;
            public uint flags;
            public IntPtr providerKey;
            public uint providerDataSize;
            public IntPtr providerData;
            public Guid layerKey;
            public Guid subLayerKey;
            public FWP_VALUE0 weight;
            public uint numFilterConditions;
            public IntPtr filterCondition;
            public FWPM_ACTION0 action;
            public ulong context0; // Union: UINT64 rawContext / GUID providerContextKey
            public ulong context1;
            public IntPtr reserved;
            public ulong filterId;
            public FWP_VALUE0 effectiveWeight;
        }

        private const string Dll = "fwpuclnt.dll";

        [DllImport(Dll, CharSet = CharSet.Unicode)]
        public static extern uint FwpmEngineOpen0(string? serverName, uint authnService, IntPtr authIdentity, IntPtr session, out IntPtr engineHandle);

        [DllImport(Dll)]
        public static extern uint FwpmEngineClose0(IntPtr engineHandle);

        [DllImport(Dll)]
        public static extern uint FwpmTransactionBegin0(IntPtr engineHandle, uint flags);

        [DllImport(Dll)]
        public static extern uint FwpmTransactionCommit0(IntPtr engineHandle);

        [DllImport(Dll)]
        public static extern uint FwpmTransactionAbort0(IntPtr engineHandle);

        [DllImport(Dll)]
        public static extern uint FwpmProviderAdd0(IntPtr engineHandle, ref FWPM_PROVIDER0 provider, IntPtr sd);

        [DllImport(Dll)]
        public static extern uint FwpmProviderDeleteByKey0(IntPtr engineHandle, ref Guid key);

        [DllImport(Dll)]
        public static extern uint FwpmSubLayerAdd0(IntPtr engineHandle, ref FWPM_SUBLAYER0 subLayer, IntPtr sd);

        [DllImport(Dll)]
        public static extern uint FwpmSubLayerDeleteByKey0(IntPtr engineHandle, ref Guid key);

        [DllImport(Dll)]
        public static extern uint FwpmFilterAdd0(IntPtr engineHandle, ref FWPM_FILTER0 filter, IntPtr sd, out ulong id);

        [DllImport(Dll)]
        public static extern uint FwpmFilterDeleteByKey0(IntPtr engineHandle, ref Guid key);

        [DllImport(Dll)]
        public static extern uint FwpmFilterGetByKey0(IntPtr engineHandle, ref Guid key, out IntPtr filter);

        [DllImport(Dll)]
        public static extern void FwpmFreeMemory0(ref IntPtr p);
    }
}
