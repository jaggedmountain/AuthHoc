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
        public const string Acr = "acr";

        /// <summary>
        /// Private access-token claim: the grant chain the token was issued from. Bearer validation refuses the token
        /// once that chain is revoked — code replay or refresh-token reuse — so stolen tokens die with the chain.
        /// </summary>
        public const string GrantChain = "authhoc_grant";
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

        // RFC 8176 values for a passkey: possession of a software-backed key, a presence test, and — when the
        // authenticator checked a PIN or biometric — a second factor.
        public const string SoftwareKey = "swk";
        public const string UserPresence = "user";
        public const string MultiFactor = "mfa";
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
