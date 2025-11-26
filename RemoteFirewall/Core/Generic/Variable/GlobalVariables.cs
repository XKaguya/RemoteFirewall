using System.ComponentModel;

namespace RemoteFirewall.Core.Generic.Variable;

public class GlobalVariables
{
    [Description("Whether or not execute auto update on startup.\n Default value: true")]
    public static bool AutoUpdate { get; set; } = true;
    [Description("Set custom Web ui port.\n Default value: 5000")]
    public static int WebUiPort { get; set; } = 5000;
}