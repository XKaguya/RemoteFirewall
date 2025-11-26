using System.Net;
using RemoteFirewall.Core.Generic.Variable;
using WindivertDotnet;

namespace RemoteFirewall.Core.Generic.Api;

public class PacketProcessor
{
    private static readonly ILogger<PacketProcessor> Logger = Program.LoggerFactory.CreateLogger<PacketProcessor>();
    private static WinDivert? Divert { get; set; }
    private static CancellationTokenSource? _cts = new();

    private static volatile int _droppedPacketCount;
    public static int DroppedPacketCount => _droppedPacketCount;
        
    public static event Func<Task>? OnDroppedPacketCountChanged;
        
    private static async Task IncrementDroppedPacketCount()
    {
        Interlocked.Increment(ref _droppedPacketCount);
            
        var handlers = OnDroppedPacketCountChanged;
        if (handlers != null)
        {
            await Task.WhenAll(handlers.GetInvocationList()
                .Cast<Func<Task>>()
                .Select(handler => handler.Invoke()));
        }
    }
        
    private static unsafe void GetIpAddresses(IPV4Header* header, out IPAddress srcIpAddr, out IPAddress dstIpAddr)
    {
        IPAddress srcIp = header->SrcAddr;
        IPAddress dstIp = header->DstAddr;
        srcIpAddr = srcIp;
        dstIpAddr = dstIp;
    }

    private static unsafe void GetIpAddresses(IPV6Header* header, out IPAddress srcIpAddr, out IPAddress dstIpAddr)
    {
        IPAddress srcIp = header->SrcAddr;
        IPAddress dstIp = header->DstAddr;
        srcIpAddr = srcIp;
        dstIpAddr = dstIp;
    }
    
    public static async Task<bool> SwitchCapture()
    {
        try
        {
            if (!GlobalStaticVariables.IsDefensing)
            {
                _cts = new CancellationTokenSource();
                await RunCapture(_cts.Token);
                return true;
            }

            await StopCapture();
            return true;
        }
        catch (Exception)
        {
            return false;
        }
    }
    
    private static async Task RunCapture(CancellationToken cancellationToken)
    {
        GlobalStaticVariables.IsDefensing = true;
        
        Filter filter = Filter.True;

        if (GlobalStaticVariables.Ports.Any())
        {
            foreach (var port in GlobalStaticVariables.Ports)
            {
                Logger.LogInformation($"Port {port} is added.");
                filter = Filter.True.And(f => f.Tcp.DstPort == port);
            }
        }

        Divert = new WinDivert(filter, WinDivertLayer.Network);
        WinDivertAddress addr = new();
        WinDivertPacket packet = new();

        try
        {
            Logger.LogInformation($"Starting Interceptor.");
                
            while (!cancellationToken.IsCancellationRequested)
            {
                if (Divert != null)
                {
                    await Divert.RecvAsync(packet, addr, cancellationToken);

                    if (ProcessPacket(packet))
                    {
                        await Divert.SendAsync(packet, addr, cancellationToken);
                    }
                }
            }
        }
        catch (OperationCanceledException)
        {
            Logger.LogInformation($"Stop Interceptor.");
            GlobalStaticVariables.IsDefensing = false;
        }
        finally
        {
            Divert?.Dispose();
            GlobalStaticVariables.IsDefensing = false;
        }
    }

    private static async Task StopCapture()
    {
        if (_cts != null)
        {
            await _cts.CancelAsync();
            await Task.Delay(100);

            GlobalStaticVariables.IsDefensing = false;
            _droppedPacketCount = 0;
            Logger.LogInformation("Capture has now stopped.");
        }
        else
        {
            Logger.LogInformation("Capture is not running.");
        }
    }

    private static bool IsValidIp(IPAddress? srcIp, IPAddress? dstIp)
    {
        return srcIp != null && dstIp != null;
    }

    private static bool ProcessPacket(WinDivertPacket packet)
    {
        if (!GlobalStaticVariables.IsDefensing)
        {
            return true;
        }

        bool shouldDrop = false;
        IPAddress? srcIpAddr = null;
        IPAddress? dstIpAddr = null;

        try
        {
            WinDivertParseResult result = packet.GetParseResult();
        
            unsafe
            {
                if (result.IPV4Header != null && result.IPV4Header->ToString() != "0x00000000")
                {
                    Logger.LogTrace("Detected IPv4 header.");
                    GetIpAddresses(result.IPV4Header, out srcIpAddr, out dstIpAddr);
                }
                else if (result.IPV6Header != null && result.IPV6Header->ToString() != "0x00000000")
                {
                    Logger.LogTrace("Detected IPv6 header.");
                    GetIpAddresses(result.IPV6Header, out srcIpAddr, out dstIpAddr);
                }
                else
                {
                    Logger.LogError("ERROR While processing packet header.");
                    shouldDrop = true;
                }
            }

            if (!shouldDrop)
            {
                shouldDrop = IsValidIp(srcIpAddr, dstIpAddr) && !WhitelistProcessor.IsIpInWhitelist(srcIpAddr) && !WhitelistProcessor.IsIpInWhitelist(dstIpAddr);
            }
        }
        catch (Exception e)
        {
            Logger.LogError(e, "Packet processing error");
            shouldDrop = true;
        }

        if (shouldDrop)
        {
            GlobalStaticVariables.RecentlyDroppedSrcIpAddress = srcIpAddr;
            GlobalStaticVariables.RecentlyDroppedDstIpAddress = dstIpAddr;
            
            _ = Task.Run(async () => 
            {
                try
                {
                    await IncrementDroppedPacketCount();
                    Logger.LogInformation($"Dropped count updated to: {DroppedPacketCount}");
                    
                    Logger.LogDebug($"Dropped Src Ip: {srcIpAddr}, Dst: {dstIpAddr}");
                    Logger.LogDebug($"{srcIpAddr} in whitelist: {WhitelistProcessor.IsIpInWhitelist(srcIpAddr)}");
                    Logger.LogDebug($"{dstIpAddr} in whitelist: {WhitelistProcessor.IsIpInWhitelist(dstIpAddr)}");
                }
                catch (Exception ex)
                {
                    Logger.LogError(ex, "Failed to increment counter");
                }
            });

            return false;
        }

        return true;
    }
}