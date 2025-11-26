using System.Net;
using System.Text;
using System.Xml.Serialization;
using Newtonsoft.Json;

namespace RemoteFirewall.Core.Generic.Api
{
    [Serializable]
    public class VerifiedIp
    {
        public string Domain { get; set; } = String.Empty;
        [XmlIgnore]
        public IPAddress[]? IpAddress { get; set; }
        [XmlIgnore]
        public IPAddress[]? IpAddressV6 { get; set; }
        [XmlElement("IpAddressList")]
        public List<string> IpAddressList { get; set; } = new List<string>();
        [XmlElement("IpAddressV6List")]
        public List<string> IpAddressV6List { get; set; } = new List<string>();

        public override string ToString()
        {
            var sb = new StringBuilder();
    
            sb.Append($"Domain: {Domain} | ");
    
            sb.Append("IPv4: [");
            if (IpAddress != null)
            {
                sb.Append(string.Join(", ", IpAddress.Select(ip => ip.ToString())));
            }
            sb.Append("] | ");
    
            sb.Append("IPv6: [");
            if (IpAddressV6 != null)
            {
                sb.Append(string.Join(", ", IpAddressV6.Select(ip => ip.ToString())));
            }
            sb.Append("] | ");
    
            sb.Append("IPv4 List: [");
            sb.Append(string.Join(", ", IpAddressList));
            sb.Append("] | ");
    
            sb.Append("IPv6 List: [");
            sb.Append(string.Join(", ", IpAddressV6List));
            sb.Append("]");

            return sb.ToString();
        }
    }
}