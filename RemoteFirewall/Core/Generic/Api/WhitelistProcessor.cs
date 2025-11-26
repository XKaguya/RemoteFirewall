using System.Net;
using System.Net.Sockets;
using System.Xml.Serialization;
using Newtonsoft.Json;

namespace RemoteFirewall.Core.Generic.Api;

    public class WhitelistProcessor
    {
        private static readonly ILogger<WhitelistProcessor> Logger = Program.LoggerFactory.CreateLogger<WhitelistProcessor>();
        
        private static List<VerifiedIp> _verifiedIpList = new();

        public static List<VerifiedIp> GetVerifiedIpList()
        {
            return _verifiedIpList;
        }

        public static void RemoveAllIp()
        {
            _verifiedIpList.Clear();
            SaveVerifiedIpListToXml("verifiedIp.xml");
        }
        
        public static IPAddress[] GetIpAddressesFromDomain(string domain)
        {
            try
            {
                return Dns.GetHostAddresses(domain);
            }
            catch (Exception ex)
            {
                Logger.LogError($"Error resolving domain '{domain}': {ex.Message}");
                return Array.Empty<IPAddress>();
            }
        }

        public static VerifiedIp? GetVerifiedIp(string domain)
        {
            return _verifiedIpList?
                .FirstOrDefault(x => 
                    !string.IsNullOrEmpty(x.Domain) && 
                    x.Domain.Equals(domain, StringComparison.OrdinalIgnoreCase));
        }

        public static VerifiedIp? GetVerifiedIp(IPAddress ipAddress)
        {
            return _verifiedIpList?
                .FirstOrDefault(x => 
                    x.IpAddress?.Any(addr => addr.Equals(ipAddress)) == true ||
                    x.IpAddressList?.Contains(ipAddress.ToString()) == true || 
                    x.IpAddressV6List.Contains(ipAddress.ToString()));
        }
        
        public static bool RemoveFromVerified(VerifiedIp verifiedIp)
        {
            if (_verifiedIpList.Contains(verifiedIp))
            {
                _verifiedIpList.Remove(verifiedIp);
                SaveVerifiedIpListToXml("verifiedIp.xml");
                
                return true;
            }
            
            return false;
        }

        public static bool AddIpIntoVerifiedList(string domain)
        {
           IPAddress[] ipAddresses = GetIpAddressesFromDomain(domain);
           if (ipAddresses.Length != 0)
           {
               foreach (IPAddress ipAddr in ipAddresses)
               {
                   if (IsIpInWhitelist(ipAddr))
                   {
                       Logger.LogError($"Domain {domain} with ip {ipAddr} is already in whitelist.");
                       return false;
                   }
                   
                   VerifiedIp? verifiedIp = new VerifiedIp
                   {
                       Domain = domain
                   };
                   
                   switch (ipAddr.AddressFamily)
                   {
                       case AddressFamily.InterNetworkV6:
                           verifiedIp.IpAddressV6 = new[] { ipAddr }.Select(x => x).ToArray();
                           _verifiedIpList.Add(verifiedIp);
                           Logger.LogDebug($"Added Addr: {string.Join(", ", verifiedIp.IpAddressV6.Select(ip => ip.ToString()))}");
                           
                           SaveVerifiedIpListToXml("verifiedIp.xml");
                           continue;

                       case AddressFamily.InterNetwork:
                           verifiedIp.IpAddress = new[] { ipAddr }.Select(x => x).ToArray();
                           _verifiedIpList.Add(verifiedIp);
                           Logger.LogDebug($"Added Addr: {string.Join(", ", verifiedIp.IpAddress.Select(ip => ip.ToString()))}");
                           
                           SaveVerifiedIpListToXml("verifiedIp.xml");
                           continue;

                       default:
                           verifiedIp = null;
                           continue;
                   }
               }

               return true;
           }
           
           return false;
        }
        
        public static bool AddIpIntoVerifiedList(IPAddress ipAddress)
        {
            if (IsIpInWhitelist(ipAddress))
            {
                Logger.LogError($"IP {ipAddress} is already in whitelist.");
                return false;
            }
            
            VerifiedIp verifiedIp = new VerifiedIp()
            {
                Domain = "IGNORE",
            };
            
            switch (ipAddress.AddressFamily)
            {
                case AddressFamily.InterNetworkV6:
                    verifiedIp.IpAddressV6 = new[] { ipAddress }.Select(x => x).ToArray();
                    _verifiedIpList.Add(verifiedIp);
                    Logger.LogDebug($"Added Addr: {string.Join(", ", verifiedIp.IpAddressV6.Select(ip => ip.ToString()))}");
                    
                    SaveVerifiedIpListToXml("verifiedIp.xml");
                    return true;

                case AddressFamily.InterNetwork:
                    verifiedIp.IpAddress = new[] { ipAddress }.Select(x => x).ToArray();
                    _verifiedIpList.Add(verifiedIp);
                    Logger.LogDebug($"Added Addr: {string.Join(", ", verifiedIp.IpAddress.Select(ip => ip.ToString()))}");
                    
                    SaveVerifiedIpListToXml("verifiedIp.xml");
                    return true;

                default:
                    return false;
            }
        }

        public static bool IsIpInWhitelist(IPAddress ipAddress)
        {
            if (ipAddress == null)
            {
                throw new ArgumentNullException(nameof(ipAddress));
            }

            if (_verifiedIpList == null || _verifiedIpList.Count == 0)
            {
                return false;
            }

            try
            {
                foreach (var verifiedIp in _verifiedIpList)
                {
                    if (verifiedIp.IpAddress != null && (verifiedIp.IpAddress.Contains(ipAddress) || verifiedIp.IpAddress.Equals(ipAddress)))
                    {
                        return true;
                    }
                    
                    if (verifiedIp.IpAddressV6 != null && (verifiedIp.IpAddressV6.Contains(ipAddress) || verifiedIp.IpAddressV6.Equals(ipAddress)))
                    {
                        return true;
                    }
                }
            }
            catch (Exception ex)
            {
                Logger.LogError(ex, "Error checking IP whitelist for {IPAddress}", ipAddress);
                throw;
            }
    
            return false;
        }

        public static void RefreshCachedDomainIp()
        {
            HashSet<string> domains = new HashSet<string>();
            
            foreach (VerifiedIp verifiedIp in _verifiedIpList)
            {
                domains.Add(verifiedIp.Domain);
            }
            
            foreach (string domain in domains)
            {
                List<VerifiedIp> tempVerifiedIpList = _verifiedIpList.ToList();

                foreach (VerifiedIp verifiedIp in tempVerifiedIpList)
                {
                    if (verifiedIp.Domain != "IGNORE")
                    {
                        _verifiedIpList.Remove(verifiedIp);
                        AddIpIntoVerifiedList(domain);
                    }
                }
            }
        }
        
        private static void SaveVerifiedIpListToXml(string filePath)
        {
            try
            {
                if (string.IsNullOrWhiteSpace(filePath))
                {
                    filePath = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "verifiedIp.xml");
                }
                
                foreach (var verifiedIp in _verifiedIpList)
                {
                    verifiedIp.IpAddressList = verifiedIp.IpAddress?.Select(ip => ip.ToString()).ToList() ?? new List<string>();
                    verifiedIp.IpAddressV6List = verifiedIp.IpAddressV6?.Select(ip => ip.ToString()).ToList() ?? new List<string>();
                }
                
                string directory = Path.GetDirectoryName(filePath);
                if (!string.IsNullOrEmpty(directory) && !Directory.Exists(directory))
                {
                    Directory.CreateDirectory(directory);
                }
                
                var serializer = new XmlSerializer(typeof(List<VerifiedIp>));
                using (var writer = new StreamWriter(filePath))
                {
                    serializer.Serialize(writer, _verifiedIpList);
                }
                
                Logger.LogInformation($"Verified IP list saved to {filePath}");
            }
            catch (Exception ex)
            {
                Logger.LogError($"Error saving VerifiedIpList: {ex.Message}");
            }
        }

        public static void LoadVerifiedIpListFromXml(string filePath)
        {
            try
            {
                if (string.IsNullOrWhiteSpace(filePath))
                {
                    filePath = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "verifiedIp.xml");
                }
                
                if (!File.Exists(filePath))
                {
                    _verifiedIpList = new List<VerifiedIp>();
                    SaveVerifiedIpListToXml(filePath);
                    Logger.LogInformation($"Created new verified IP file at {filePath}");
                    return;
                }
                
                var serializer = new XmlSerializer(typeof(List<VerifiedIp>));
                using (var reader = new StreamReader(filePath))
                {
                    _verifiedIpList = (List<VerifiedIp>)serializer.Deserialize(reader);
                    
                    foreach (var verifiedIp in _verifiedIpList)
                    {
                        verifiedIp.IpAddress = verifiedIp.IpAddressList?.Select(IPAddress.Parse).ToArray();
                        verifiedIp.IpAddressV6 = verifiedIp.IpAddressV6List?.Select(IPAddress.Parse).ToArray();
                    }
                }

                Logger.LogInformation($"Loaded verified IP list from {filePath}");
            }
            catch (Exception ex)
            {
                Logger.LogError($"Error loading IP list: {ex.Message}");
                _verifiedIpList = new List<VerifiedIp>();
            }
        }
        
        public static bool RemoveIpFromWhitelist(IPAddress ipAddress)
        {
            try
            {
                var ipToRemove = _verifiedIpList.FirstOrDefault(ip => 
                    (ip.IpAddress != null && ip.IpAddress.Contains(ipAddress)) ||
                    (ip.IpAddressV6 != null && ip.IpAddressV6.Contains(ipAddress)));

                if (ipToRemove != null)
                {
                    if (ipToRemove.IpAddress != null)
                    {
                        ipToRemove.IpAddress = ipToRemove.IpAddress.Where(ip => !ip.Equals(ipAddress)).ToArray();
                        if (ipToRemove.IpAddress.Length == 0)
                        {
                            ipToRemove.IpAddress = null;
                        }
                    }

                    if (ipToRemove.IpAddressV6 != null)
                    {
                        ipToRemove.IpAddressV6 = ipToRemove.IpAddressV6.Where(ip => !ip.Equals(ipAddress)).ToArray();
                        if (ipToRemove.IpAddressV6.Length == 0)
                        {
                            ipToRemove.IpAddressV6 = null;
                        }
                    }
                    
                    if (ipToRemove.IpAddress == null && ipToRemove.IpAddressV6 == null)
                    {
                        _verifiedIpList.Remove(ipToRemove);
                    }

                    Logger.LogDebug($"Removed IP: {ipAddress}");
                    return true;
                }

                Logger.LogDebug($"IP not found in whitelist: {ipAddress}");
                return false;
            }
            catch (Exception ex)
            {
                Logger.LogError($"Error removing IP {ipAddress}: {ex.Message}");
                return false;
            }
        }
        
        public static bool RemoveDomainFromWhitelist(string domain)
        {
            try
            {
                int removedCount = _verifiedIpList.RemoveAll(ip => 
                    ip.Domain.Equals(domain, StringComparison.OrdinalIgnoreCase));
                
                if (removedCount > 0)
                {
                    Logger.LogInformation($"Removed {removedCount} entries for domain: {domain}");
                    return true;
                }
                
                Logger.LogDebug($"Domain not found in whitelist: {domain}");
                return false;
            }
            catch (Exception ex)
            {
                Logger.LogError($"Error removing domain {domain}: {ex.Message}");
                return false;
            }
        }
    }