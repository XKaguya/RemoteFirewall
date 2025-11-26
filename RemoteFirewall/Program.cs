using System.ComponentModel;
using System.Reflection;
using System.Xml;
using Blazored.LocalStorage;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Logging.Abstractions;
using RemoteFirewall.Components;
using RemoteFirewall.Core.Auth;
using RemoteFirewall.Core.Extern;
using RemoteFirewall.Core.Generic.Attribute;
using RemoteFirewall.Core.Generic.Variable;

namespace RemoteFirewall;

public class Program
{
    public const string Version = "1.0.0";
    public static ILoggerFactory LoggerFactory { get; set; } = NullLoggerFactory.Instance;
    private static ILogger Logger { get; set; } = NullLogger.Instance;

    private static IHostBuilder CreateHostBuilder(string[] args) =>
        Host.CreateDefaultBuilder(args)
            .ConfigureServices((hostContext, services) =>
            {
                services.AddLogging(builder =>
                {
                    builder.AddConsole();
                    builder.AddFilter((category, level) => level >= LogLevel.Information);
                });
            });
    
    public static void Main(string[] args)
    {
        var builder = WebApplication.CreateBuilder(args);
        ParseConfig();
        builder.WebHost.UseUrls($"http://0.0.0.0:{GlobalVariables.WebUiPort}");
        
        var host = CreateHostBuilder(args).Build();
        LoggerFactory = host.Services.GetRequiredService<ILoggerFactory>();
        Logger = LoggerFactory.CreateLogger<Program>();

        if (GlobalVariables.AutoUpdate)
        {
            AutoUpdate.StartAutoUpdateTask();
            Logger.LogInformation("Check updates...");
        }
        
        Logger.LogInformation("Application started");

        // Add services to the container.
        builder.Services.AddRazorComponents()
            .AddInteractiveServerComponents();
        
        builder.Services.AddAuthentication();
        builder.Services.AddAuthorization();
        builder.Services.AddControllers();
        builder.Services.AddHttpClient();
        builder.Services.AddBlazoredLocalStorage();
        
        builder.Services.AddScoped<User>();
        builder.Services.TryAddSingleton<IHttpContextAccessor, HttpContextAccessor>();

        var app = builder.Build();

        // Configure the HTTP request pipeline.
        if (!app.Environment.IsDevelopment())
        {
            app.UseExceptionHandler("/Error", createScopeForErrors: true);
            // The default HSTS value is 30 days. You may want to change this for production scenarios, see https://aka.ms/aspnetcore-hsts.
            app.UseHsts();
        }
        
        app.UseRouting();
        app.UseHttpsRedirection();
        app.UseAntiforgery();
        app.MapStaticAssets();
        app.MapRazorComponents<App>()
            .AddInteractiveServerRenderMode();
        app.MapControllers();

        app.Run();
    }

    private static bool ParseConfig()
    {
        try
        {
            if (!File.Exists("settings.xml"))
            {
                Logger.LogError("Config file not exist.");
                File.WriteAllText("settings.xml", string.Empty);

                SaveSettingsToLocalFile("settings.xml");  
            }

            LoadFromXml("settings.xml");
            return true;
        }
        catch (Exception ex)
        {
            Logger.LogError(ex.Message + ex.StackTrace);
            return false;
        }
    }
    
    private static void LoadFromXml(string filePath)
    {
        try
        {
            XmlDocument doc = new XmlDocument();
            doc.Load(filePath);

            XmlNode root = doc.DocumentElement;

            foreach (var prop in typeof(GlobalVariables).GetProperties())
            {
                if (prop.GetCustomAttribute<IgnoreSettingAttribute>() != null)
                {
                    Logger.LogDebug($"Property '{prop.Name}' is marked with IgnoreSettingAttribute. Skipping.");
                    continue;
                }
                
                var node = root.SelectSingleNode(prop.Name);
                if (node != null)
                {
                    var value = node.InnerText;
                    if (prop.PropertyType == typeof(ushort[]))
                    {
                        prop.SetValue(null, value.Split(',').Select(ushort.Parse).ToArray());
                    }
                    else if (prop.PropertyType == typeof(bool))
                    {
                        prop.SetValue(null, bool.Parse(value));
                    }
                    else if (prop.PropertyType == typeof(ushort))
                    {
                        prop.SetValue(null, ushort.Parse(value));
                    }
                    else
                    {
                        prop.SetValue(null, value);
                    }
                }
                else
                {
                    Logger.LogDebug($"Node '{prop.Name}' not found in XML.");
                }
            }
        }
        catch (Exception ex)
        {
            Logger.LogError($"Error loading settings from XML: {ex.Message}");
        }
    }

    private static void SaveSettingsToLocalFile(string filePath)
    {
        XmlDocument doc = new XmlDocument();
        XmlElement root = doc.CreateElement("Settings");
        doc.AppendChild(root);

        foreach (var prop in typeof(GlobalVariables).GetProperties())
        {
            var value = prop.GetValue(null);
            var descriptionAttr = (DescriptionAttribute)prop.GetCustomAttributes(typeof(DescriptionAttribute), false).FirstOrDefault();
            var description = descriptionAttr?.Description ?? string.Empty;

            if (prop.PropertyType == typeof(ushort[]))
            {
                AppendElement(doc, root, prop.Name, string.Join(",", (ushort[])value), description);
            }
            else
            {
                AppendElement(doc, root, prop.Name, value.ToString(), description);
            }
        }

        doc.Save(filePath);
    }

    private static void AppendElement(XmlDocument doc, XmlNode root, string name, string value, string description)
    {
        var element = doc.CreateElement(name);
        element.InnerText = value;
        
        foreach (var line in description.Split('\n'))
        {
            var comment = doc.CreateComment(line);
            root.AppendChild(comment);
        }

        root.AppendChild(element);
    }
}
