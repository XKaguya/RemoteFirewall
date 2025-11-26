using System.Diagnostics;
using RemoteFirewall.Core.Generic.Variable;

namespace RemoteFirewall.Core.Extern;

public class AutoUpdate
{
    private const string Author = "Xkaguya";
    private const string Project = "AnotherFirewall";
    private const string ExeName = "AnotherFirewall.exe";
    private static readonly string CurrentExePath = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, ExeName);
    private static readonly string NewExePath = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "AnotherFirewall-New.exe");
    private static readonly CancellationTokenSource CancellationTokenSource = new CancellationTokenSource();
    private static readonly ILogger<AutoUpdate> Logger = Program.LoggerFactory.CreateLogger<AutoUpdate>();

    public static void StartAutoUpdateTask()
    {
        Task.Run(async () => await AutoUpdateTask(CancellationTokenSource.Token));
    }

    private static async Task AutoUpdateTask(CancellationToken token)
    {
        while (!token.IsCancellationRequested)
        {
            CheckAndUpdate();
            await Task.Delay(TimeSpan.FromHours(1), token);
        }
    }

    private static void CheckAndUpdate()
    {
        if (!GlobalVariables.AutoUpdate)
        {
            return;
        }
        
        try
        {
            string commonUpdaterPath = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "CommonUpdater.exe");

            if (!File.Exists(commonUpdaterPath))
            {
                Logger.LogInformation("There's no CommonUpdater in the folder. Failed to update.");
                return;
            }
            
            string arguments = $"{Project} {ExeName} {Author} {Program.Version} \"{CurrentExePath}\" \"{NewExePath}\"";
            
            var startInfo = new ProcessStartInfo
            {
                FileName = commonUpdaterPath,
                Arguments = arguments,
                UseShellExecute = false,
                RedirectStandardOutput = false,
                RedirectStandardError = true
            };

            Logger.LogDebug($"Starting CommonUpdater with arguments: {arguments}");
            using var process = Process.Start(startInfo);
            if (process == null)
            {
                Logger.LogError("Failed to start CommonUpdater: Process.Start returned null.");
                return;
            }
            
            string error = process.StandardError.ReadToEnd();
            process.WaitForExit();
            
            if (!string.IsNullOrEmpty(error))
            {
                Logger.LogError($"CommonUpdater error: {error}");
            }
                
            if (process.ExitCode != 0)
            {
                Logger.LogError($"CommonUpdater exited with code {process.ExitCode}");
            }
            else
            {
                Logger.LogDebug("CommonUpdater started successfully.");
            }
        }
        catch (Exception ex)
        {
            Logger.LogError($"Failed to start CommonUpdater: {ex.Message}");
        }
    }
}