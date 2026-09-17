namespace AuthHoc.Domain;

public static class Constants
{
    /// <summary>Pseudo-client that owns a user's self-maintained claims. Client claims compose over these.</summary>
    public const string AuthHocClientId = "__authhoc__";

    public const string AdminRole = "admin";

    public static class ClaimTypes
    {
        public const string Subject = "sub";
        public const string Name = "name";
        public const string AuthTime = "auth_time";
        public const string Amr = "amr";
        public const string SessionId = "sid";
        public const string ClientId = "client_id";
        public const string Scope = "scope";
        public const string Role = "role";
    }

    public static class Amr
    {
        public const string Password = "pwd";
        public const string Otp = "otp";
        public const string X509 = "x509";
        public const string Pending = "pending";
    }

    public static class Scopes
    {
        public const string OpenId = "openid";
        public const string Profile = "profile";
        public const string Email = "email";
        public const string OfflineAccess = "offline_access";
    }

    public static class GrantTypes
    {
        public const string AuthorizationCode = "authorization_code";
        public const string ClientCredentials = "client_credentials";
        public const string RefreshToken = "refresh_token";

        /// <summary>RFC 8628.</summary>
        public const string DeviceCode = "urn:ietf:params:oauth:grant-type:device_code";
    }
}
