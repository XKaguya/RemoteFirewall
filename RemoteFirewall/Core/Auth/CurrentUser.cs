using Blazored.LocalStorage;
using System.Text.Json;
using System.Security.Cryptography;
using System.Text;

namespace RemoteFirewall.Core.Auth
{
    public class CurrentUser
    {
        private const string LocalStorageKey = "BlazorAuthorization";
        private const string HmacKey = "G6S8tSNySiX37BmmfCzW0rM3QFj8EETR";

        public static async Task<CurrentUser?> Load(ILocalStorageService localStorage)
        {
            string? encryptedData = await localStorage.GetItemAsync<string>(LocalStorageKey);

            if (string.IsNullOrEmpty(encryptedData))
            {
                return null;
            }

            return FromStorageString(encryptedData);
        }

        public static CurrentUser? FromStorageString(string encryptedData)
        {
            return StringToObj(encryptedData);
        }

        public static async Task Remove(ILocalStorageService localStorage)
        {
            await localStorage.RemoveItemAsync(LocalStorageKey);
        }

        public static async Task<CurrentUser?> Login(ILocalStorageService localStorage, LoginData loginData)
        {
            const string defaultShadowContent = "admin:mBSDO0jbwMiPQ9uUzRaR7XoOcWDLLfJvqTbgxEhHLqE=";
            
            var (isValid, shadowContent) = await GetShadowFileContent();
            if (!isValid)
            {
                return null;
            }
            
            var parts = shadowContent.Split([':'], 2, StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length != 2 ||  loginData.Username != parts[0] || loginData.Password != parts[1])
            {
                return null;
            }
            
            var user = new CurrentUser
            {
                UserName = loginData.Username,
                PassWord = parts[1],
                LastLoginTime = DateTime.Now
            };
            
            await localStorage.SetItemAsync(LocalStorageKey, JsonSerializer.Serialize(user));
            return user;
        }
        
        public static async Task<bool> ChangePasswordAsync(ILocalStorageService localStorage, string username, string oldHashedPassword, string newHashedPassword)
        {
            try
            {
                var (isValid, shadowContent) = await GetShadowFileContent();
                if (!isValid)
                {
                    return false;
                }
                
                var parts = shadowContent.Split([':'], 2);
                if (parts.Length != 2 || parts[0] != username || parts[1] != oldHashedPassword)
                {
                    return false;
                }
                
                var newContent = $"{username}:{newHashedPassword}";
                await File.WriteAllTextAsync("shadow.xml", newContent);
                
                var currentUser = await Load(localStorage);
                if (currentUser?.UserName == username)
                {
                    currentUser.PassWord = newHashedPassword;
                    await localStorage.SetItemAsync(LocalStorageKey, JsonSerializer.Serialize(currentUser));
                }

                return true;
            }
            catch (Exception ex)
            {
                Console.WriteLine($"Change password failed: {ex.Message}");
                return false;
            }
        }
        
        private static async Task<(bool IsValid, string Content)> GetShadowFileContent()
        {
            const string defaultContent = "admin:mBSDO0jbwMiPQ9uUzRaR7XoOcWDLLfJvqTbgxEhHLqE=";
            try
            {
                if (File.Exists("shadow.xml"))
                {
                    return (true, await File.ReadAllTextAsync("shadow.xml"));
                }

                await File.WriteAllTextAsync("shadow.xml", defaultContent);
                return (true, defaultContent);
            }
            catch (Exception ex)
            {
                Console.WriteLine($"File Operation failed: {ex.Message}");
                return (false, string.Empty);
            }
        }

        public async Task UpdateTime(ILocalStorageService localStorage)
        {
            LastLoginTime = DateTime.Now;
            await localStorage.SetItemAsync(LocalStorageKey, this.ToString());
        }

        public string UserName { get; set; } = string.Empty;
        public string PassWord { get; set; } = string.Empty;
        public DateTime LastLoginTime { get; set; } = DateTime.Now;

        public static CurrentUser? StringToObj(string? encryptedData)
        {
            if (string.IsNullOrEmpty(encryptedData))
            {
                return null;
            }

            return JsonSerializer.Deserialize<CurrentUser>(encryptedData);
        }

        /// <summary>
        /// Generate HMAC-SHA256 Hash bytes.
        /// </summary>
        /// <param name="inputString">Raw data</param>
        /// <param name="secretKey">Key</param>
        /// <returns>Base64 Hash bytes</returns>
        public static string HmacSha256(string inputString, string secretKey)
        {
            byte[] keyBytes = Encoding.UTF8.GetBytes(secretKey);
            byte[] inputBytes = Encoding.UTF8.GetBytes(inputString);

            using HMACSHA256 hmac = new HMACSHA256(keyBytes);
            byte[] hashBytes = hmac.ComputeHash(inputBytes);
            return Convert.ToBase64String(hashBytes);
        }
    }
}