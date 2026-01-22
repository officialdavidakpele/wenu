using Microsoft.AspNetCore.Identity;
using Microsoft.IdentityModel.Tokens;
using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Text;
using wenu.Entities;



namespace wumo.Services
{
    public class JwtService
    {
        private readonly IConfiguration _configuration;
        private readonly UserManager<Users> _userManager;

        public JwtService(IConfiguration configuration, UserManager<Users> userManager)
        {
            _configuration = configuration;
            _userManager = userManager;
        }

        public async Task<string> GenerateToken(Users user)
        {
            var jwtSettings = _configuration.GetSection("JwtSettings");
            
            // Add null checks to find which config value is missing
            var secretKey = jwtSettings["SecretKey"] 
                ?? throw new InvalidOperationException("JWT SecretKey is not configured in appsettings.json");
            var issuer = jwtSettings["Issuer"] 
                ?? throw new InvalidOperationException("JWT Issuer is not configured in appsettings.json");
            var audience = jwtSettings["Audience"] 
                ?? throw new InvalidOperationException("JWT Audience is not configured in appsettings.json");
            var expiryInMinutesStr = jwtSettings["ExpiryInMinutes"] 
                ?? throw new InvalidOperationException("JWT ExpiryInMinutes is not configured in appsettings.json");
            
            if (!int.TryParse(expiryInMinutesStr, out var expiryInMinutes))
            {
                throw new InvalidOperationException("JWT ExpiryInMinutes must be a valid integer");
            }

            if (string.IsNullOrEmpty(user.UserName!))
            {
                throw new InvalidOperationException("User username cannot be null or empty");
            }

            var key = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(secretKey));
            var credentials = new SigningCredentials(key, SecurityAlgorithms.HmacSha256);

            var roles = await _userManager.GetRolesAsync(user);

            var now = DateTime.UtcNow;
            var expires = now.AddMinutes(expiryInMinutes);

            var claims = new List<Claim>
            {
                new Claim(JwtRegisteredClaimNames.Sub, user.UserName!),
                new Claim("userId", user.Id.ToString()),
                new Claim(JwtRegisteredClaimNames.Iat,
                    new DateTimeOffset(now).ToUnixTimeSeconds().ToString(),
                    ClaimValueTypes.Integer64),
                new Claim(JwtRegisteredClaimNames.Nbf,
                    new DateTimeOffset(now).ToUnixTimeSeconds().ToString(),
                    ClaimValueTypes.Integer64)
            };

            // Add individual role claims (not JSON array)
            claims.AddRange(
                roles.Select(role => new Claim(ClaimTypes.Role, role))
            );

            var token = new JwtSecurityToken(
                issuer: issuer,
                audience: audience,
                claims: claims,
                notBefore: now,
                expires: expires,
                signingCredentials: credentials
            );

            return new JwtSecurityTokenHandler().WriteToken(token);
        }
    }
}