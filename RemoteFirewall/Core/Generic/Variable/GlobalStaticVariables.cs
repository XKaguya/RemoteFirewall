using System.Net;

namespace RemoteFirewall.Core.Generic.Variable;

public class GlobalStaticVariables
{
    public static bool IsDefensing { get; set; } = false;
    public static List<int> Ports { get; set; } = new();
    public static IPAddress? RecentlyDroppedSrcIpAddress { get; set; }
    public static IPAddress? RecentlyDroppedDstIpAddress { get; set; }
}