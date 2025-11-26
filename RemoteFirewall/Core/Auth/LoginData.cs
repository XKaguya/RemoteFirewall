using System.Security.Cryptography;
using System.Text;

namespace RemoteFirewall.Core.Auth;

public class LoginData
{
    public string Username { get; set; } = string.Empty;
    public string Password { get; set; } = string.Empty;
    
    public string HmacSha256(string inputString, string secretKey)
    {
        byte[] keyBytes = Encoding.UTF8.GetBytes(secretKey);
        byte[] inputBytes = Encoding.UTF8.GetBytes(inputString);

        using HMACSHA256 hmac = new HMACSHA256(keyBytes);
        byte[] hashBytes = hmac.ComputeHash(inputBytes);
        return Convert.ToBase64String(hashBytes);
    }
}