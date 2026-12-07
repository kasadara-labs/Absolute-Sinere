using System.Collections.Frozen;

namespace AbsoluteSinere.Infrastructure;

public enum MessageSeverity { Error, Warning, Success, Info }

/// <summary>One entry in the message dictionary. End users report only <see cref="Code"/>; administrators look up the rest.</summary>
public sealed record MessageInfo(string Code, MessageSeverity Severity, string Area, string Title, string Message, string? Resolution = null, int HttpStatus = 400);

/// <summary>
/// Message dictionary (errors, warnings, successes). Code format: severity letter + 4 digits.
/// E = error, W = warning, S = success, I = info. Areas: 1xxx sign-in and sessions, 2xxx OAuth/OIDC, 3xxx SAML,
/// 4xxx device code and QR login, 5xxx administration, 6xxx federation, 7xxx API keys, 9xxx system.
/// Text is plain ASCII by product rule.
/// </summary>
public static class Messages
{
    // ---- 1xxx sign-in and sessions ----
    public const string SignInFailed = "E1001";
    public const string AccountLocked = "E1002";
    public const string AccountDisabled = "E1003";
    public const string RequestExpired = "E1004";
    public const string SessionExpired = "E1005";
    public const string AccessDenied = "E1006";
    public const string NoSignInMethod = "E1007";
    public const string WrongUserType = "E1008";
    public const string LinkInvalid = "E1009";
    public const string PasswordPolicy = "E1010";
    public const string CurrentPasswordWrong = "E1011";
    public const string PasswordChangeRequired = "W1002";
    public const string PasswordChanged = "S1003";
    public const string PasswordSet = "S1004";
    public const string SignedOut = "S1001";
    public const string SignInSucceeded = "S1002";
    public const string SharedDeviceWarning = "W1001";

    // ---- 2xxx OAuth / OIDC ----
    public const string UnknownClient = "E2001";
    public const string InvalidRedirectUri = "E2002";
    public const string InvalidRequest = "E2003";
    public const string RequestNotSupported = "E2004";
    public const string InvalidGrant = "E2005";
    public const string InvalidClientAuth = "E2006";
    public const string InvalidScope = "E2007";
    public const string TokenReuseDetected = "E2008";

    // ---- 3xxx SAML ----
    public const string SamlRequestInvalid = "E3001";
    public const string UnknownServiceProvider = "E3002";
    public const string SamlSignatureInvalid = "E3003";
    public const string SamlAcsNotRegistered = "E3004";
    public const string SamlReplay = "E3005";

    // ---- 4xxx device code and QR login ----
    public const string DeviceCodeInvalid = "E4001";
    public const string DeviceRequestExpired = "E4002";
    public const string DeviceApproved = "S4001";
    public const string DeviceDenied = "I4001";
    public const string QrExpired = "E4101";
    public const string QrNumberMismatch = "E4102";
    public const string QrUnavailable = "E4103";
    public const string QrApproved = "S4101";
    public const string QrDenied = "I4101";
    public const string UnverifiedAppWarning = "W4001";
    public const string DifferentNetworkWarning = "W4101";

    // ---- 5xxx administration ----
    public const string ValidationFailed = "E5001";
    public const string NotFound = "E5002";
    public const string Forbidden = "E5003";
    public const string Conflict = "E5004";
    public const string AntiforgeryFailed = "E5005";
    public const string LastAdmin = "E5006";
    public const string ProtectedObject = "E5007";
    public const string Saved = "S5001";
    public const string Created = "S5002";
    public const string Deleted = "S5003";
    public const string Enabled = "S5004";
    public const string Disabled = "S5005";
    public const string SecretCreated = "S5006";
    public const string Revoked = "S5007";
    public const string KeyActivated = "S5008";
    public const string KeyRetired = "S5009";
    public const string Copied = "S5010";
    public const string Rotated = "S5011";
    public const string BulkCreated = "S5012";
    public const string InviteCreated = "S5013";
    public const string ResetLinkCreated = "S5014";
    public const string UserLocked = "S5015";
    public const string UserUnlocked = "S5016";
    public const string ImportCompleted = "S5017";
    public const string PermissionsOverridden = "S5018";
    public const string LinkEmailed = "S5019";
    public const string ResetRequested = "I1003";
    public const string ImportInvalid = "E5008";
    public const string NotLocalUser = "E5009";
    public const string LinkIsSecret = "W5004";
    public const string ReadOnly = "W5001";
    public const string UnsavedChanges = "W5002";
    public const string SecretShownOnce = "W5003";

    // ---- 6xxx federation ----
    public const string FederationFailed = "E6001";
    public const string FederationUnavailable = "E6002";
    public const string FederationNotProvisioned = "E6003";
    public const string FederationTestFailed = "E6004";
    public const string FederationTestOk = "S6001";

    // ---- 7xxx API keys ----
    public const string ApiKeyInvalid = "E7001";

    // ---- 9xxx system ----
    public const string Unexpected = "E9001";
    public const string RateLimited = "E9002";
    public const string Unavailable = "E9003";

    public static readonly FrozenDictionary<string, MessageInfo> All = new MessageInfo[]
    {
        new(SignInFailed, MessageSeverity.Error, "Sign-in", "Sign-in failed", "The username or password is incorrect.", "Check the username. Repeated failures lock the account temporarily.", 401),
        new(AccountLocked, MessageSeverity.Error, "Sign-in", "Account locked", "Too many failed attempts. The account is locked for a short time.", "Wait 15 minutes, or have an administrator reset the password with the bootstrap-admin command.", 423),
        new(AccountDisabled, MessageSeverity.Error, "Sign-in", "Account disabled", "This account is disabled.", "An administrator can enable the user in Admin > Users.", 403),
        new(RequestExpired, MessageSeverity.Error, "Sign-in", "Request expired", "This sign-in request has expired or was already used. Return to the application and start again.", "Sign-in requests are valid for 15 minutes and can be completed once. Ask the user to restart sign-in from the application."),
        new(SessionExpired, MessageSeverity.Error, "Sign-in", "Session expired", "Your session has ended. Sign in again to continue.", "Sessions end after the idle or absolute timeout, on sign-out, or when revoked by an administrator.", 401),
        new(AccessDenied, MessageSeverity.Error, "Sign-in", "Access denied", "Your account is not allowed to sign in here.", "Check the user type, role assignments and federation provisioning settings.", 403),
        new(NoSignInMethod, MessageSeverity.Error, "Sign-in", "No sign-in method", "No sign-in method is available.", "Enable a federation provider or local sign-in."),
        new(WrongUserType, MessageSeverity.Error, "Sign-in", "Not an IdP user", "This account cannot administer the identity platform.", "Only IdP users can hold platform roles. Change the user type in Admin > Users.", 403),
        new(LinkInvalid, MessageSeverity.Error, "Sign-in", "Link not valid", "This link is invalid, has expired or was already used. Ask your administrator for a new one.", "Invite links last 72 hours and reset links 60 minutes; each works once and issuing a new one cancels the previous one."),
        new(PasswordPolicy, MessageSeverity.Error, "Sign-in", "Password not accepted", "Choose a longer password that is not easy to guess.", "Passwords need at least 12 characters, must not contain the username and must not be a common password."),
        new(CurrentPasswordWrong, MessageSeverity.Error, "Sign-in", "Current password incorrect", "The current password is incorrect."),
        new(PasswordChangeRequired, MessageSeverity.Warning, "Sign-in", "New password required", "Choose a new password to continue.", "Set when an administrator gives a temporary password."),
        new(PasswordChanged, MessageSeverity.Success, "Sign-in", "Password changed", "Your password was changed. Other sessions were signed out."),
        new(PasswordSet, MessageSeverity.Success, "Sign-in", "Password set", "Your password is set. Sign in to continue."),
        new(ResetRequested, MessageSeverity.Info, "Sign-in", "Check your email", "If the account exists and has an email address, a reset link is on its way. It expires soon, so use it promptly."),
        new(SignedOut, MessageSeverity.Success, "Sign-in", "Signed out", "Your session on this browser has ended."),
        new(SignInSucceeded, MessageSeverity.Success, "Sign-in", "Signed in", "You are signed in."),
        new(SharedDeviceWarning, MessageSeverity.Warning, "Sign-in", "Shared device", "On shared devices, also close the browser after signing out."),

        new(UnknownClient, MessageSeverity.Error, "OAuth/OIDC", "Unknown application", "This application is not registered or is disabled.", "Check the client_id and that the client and its application are enabled."),
        new(InvalidRedirectUri, MessageSeverity.Error, "OAuth/OIDC", "Invalid return address", "The application asked to return you to an address that is not registered.", "Add the exact redirect URI to the client. Matching is exact, including trailing slashes."),
        new(InvalidRequest, MessageSeverity.Error, "OAuth/OIDC", "Invalid request", "The sign-in request was malformed.", "Check required parameters (state, PKCE S256 code_challenge) and that no parameter is repeated."),
        new(RequestNotSupported, MessageSeverity.Error, "OAuth/OIDC", "Unsupported request", "This kind of sign-in request is not supported.", "Request objects (request, request_uri) are not supported."),
        new(InvalidGrant, MessageSeverity.Error, "OAuth/OIDC", "Invalid grant", "The code or token is invalid, expired or already used.", "Codes are single-use and short-lived; refresh tokens rotate on every use."),
        new(InvalidClientAuth, MessageSeverity.Error, "OAuth/OIDC", "Client authentication failed", "The client credentials are invalid.", "Check the client secret and that it is not expired or revoked.", 401),
        new(InvalidScope, MessageSeverity.Error, "OAuth/OIDC", "Scope not allowed", "A requested scope is not allowed for this application.", "Add the scope to the client's allowed scopes."),
        new(TokenReuseDetected, MessageSeverity.Error, "OAuth/OIDC", "Token reuse detected", "A refresh token or code was used twice. The related tokens were revoked.", "Possible token theft. Review the audit log for the client and user."),

        new(SamlRequestInvalid, MessageSeverity.Error, "SAML", "Invalid SAML request", "The application sent a sign-in request that could not be accepted.", "Check the AuthnRequest destination, issue instant, version and size."),
        new(UnknownServiceProvider, MessageSeverity.Error, "SAML", "Unknown SAML application", "This SAML application is not registered or is disabled.", "Register the SP entity ID in Admin > Service providers."),
        new(SamlSignatureInvalid, MessageSeverity.Error, "SAML", "SAML signature invalid", "The sign-in request signature could not be verified.", "Upload the SP's current signing certificate; only rsa-sha256 and rsa-sha512 are accepted."),
        new(SamlAcsNotRegistered, MessageSeverity.Error, "SAML", "Unregistered return address", "The SAML application asked to receive the response at an address that is not registered.", "Add the ACS URL to the service provider."),
        new(SamlReplay, MessageSeverity.Error, "SAML", "SAML request replayed", "This SAML request was already used.", "The SP must generate a new request ID for each sign-in."),

        new(DeviceCodeInvalid, MessageSeverity.Error, "Device code", "Code not valid", "That code is not valid or has expired. Check the code shown on your device.", "Device codes expire after 10 minutes."),
        new(DeviceRequestExpired, MessageSeverity.Error, "Device code", "Device request expired", "This device request is no longer valid. Start again on your device."),
        new(DeviceApproved, MessageSeverity.Success, "Device code", "Device connected", "Access approved. Return to your device."),
        new(DeviceDenied, MessageSeverity.Info, "Device code", "Request denied", "The device was not given access."),
        new(QrExpired, MessageSeverity.Error, "QR login", "QR code expired", "This QR code is no longer valid. Start again on the other screen.", "QR codes expire after 2 minutes and can be used once."),
        new(QrNumberMismatch, MessageSeverity.Error, "QR login", "Number did not match", "The number did not match, so the request was denied.", "Possible phishing attempt. Review QR login activity for the user."),
        new(QrUnavailable, MessageSeverity.Error, "QR login", "QR sign-in unavailable", "QR sign-in is not available for this request.", "Enable QR login on the application. It is never available for platform administration."),
        new(QrApproved, MessageSeverity.Success, "QR login", "Sign-in approved", "Return to the other screen. It will continue automatically."),
        new(QrDenied, MessageSeverity.Info, "QR login", "Sign-in denied", "Nobody was signed in."),
        new(UnverifiedAppWarning, MessageSeverity.Warning, "Device code", "Unverified application", "Only continue if you started this request yourself on a device you control."),
        new(DifferentNetworkWarning, MessageSeverity.Warning, "QR login", "Different network", "The requesting device is on a different network from this phone."),

        new(ValidationFailed, MessageSeverity.Error, "Administration", "Check the highlighted fields", "Some values are missing or invalid."),
        new(NotFound, MessageSeverity.Error, "Administration", "Not found", "The item does not exist or was deleted.", null, 404),
        new(Forbidden, MessageSeverity.Error, "Administration", "Permission denied", "Your role does not allow this action.", "Writes require platform.admin; reads require platform.auditor or platform.admin.", 403),
        new(Conflict, MessageSeverity.Error, "Administration", "Conflict", "The change conflicts with existing data.", null, 409),
        new(AntiforgeryFailed, MessageSeverity.Error, "Administration", "Security check failed", "The page is out of date. Reload and try again."),
        new(LastAdmin, MessageSeverity.Error, "Administration", "Last administrator", "At least one active platform administrator must remain."),
        new(ProtectedObject, MessageSeverity.Error, "Administration", "Built-in item", "Built-in items cannot be changed or deleted."),
        new(Saved, MessageSeverity.Success, "Administration", "Saved", "Changes saved."),
        new(Created, MessageSeverity.Success, "Administration", "Created", "Item created."),
        new(Deleted, MessageSeverity.Success, "Administration", "Deleted", "Item deleted."),
        new(Enabled, MessageSeverity.Success, "Administration", "Enabled", "Item enabled."),
        new(Disabled, MessageSeverity.Success, "Administration", "Disabled", "Item disabled."),
        new(SecretCreated, MessageSeverity.Success, "Administration", "Secret created", "Copy the secret now. It is shown only once."),
        new(Revoked, MessageSeverity.Success, "Administration", "Revoked", "Access revoked."),
        new(KeyActivated, MessageSeverity.Success, "Administration", "Key activated", "New tokens and assertions are signed with this key."),
        new(KeyRetired, MessageSeverity.Success, "Administration", "Key retired", "The key is no longer published."),
        new(Copied, MessageSeverity.Success, "Administration", "Copied", "Copied to the clipboard."),
        new(Rotated, MessageSeverity.Success, "Administration", "Rotated", "A new credential was issued."),
        new(BulkCreated, MessageSeverity.Success, "Administration", "Items created", "The items were created. Existing names were skipped."),
        new(InviteCreated, MessageSeverity.Success, "Administration", "Invite link created", "Send the link to the user over a trusted channel. It works once."),
        new(ResetLinkCreated, MessageSeverity.Success, "Administration", "Reset link created", "Send the link to the user over a trusted channel. It works once and expires in 60 minutes."),
        new(UserLocked, MessageSeverity.Success, "Administration", "Account locked", "The user is signed out everywhere and cannot sign in until unlocked."),
        new(UserUnlocked, MessageSeverity.Success, "Administration", "Account unlocked", "The user can sign in again."),
        new(ImportCompleted, MessageSeverity.Success, "Administration", "Import finished", "Users were created. Rows with errors or existing usernames were skipped."),
        new(PermissionsOverridden, MessageSeverity.Success, "Administration", "Permissions saved", "The user's permission exceptions were saved. New tokens use them."),
        new(LinkEmailed, MessageSeverity.Success, "Administration", "Link emailed", "The one-time link was emailed to the user. It is not shown to administrators."),
        new(ImportInvalid, MessageSeverity.Error, "Administration", "Import has errors", "Some rows are invalid. Fix them or import only the valid rows."),
        new(NotLocalUser, MessageSeverity.Error, "Administration", "Not a local account", "Passwords are managed by the user's sign-in provider.", "Password actions apply to local accounts only. Lock and permissions apply to every user."),
        new(LinkIsSecret, MessageSeverity.Warning, "Administration", "Link is a secret", "Anyone with this link can set the user's password. It is shown only once."),
        new(ReadOnly, MessageSeverity.Warning, "Administration", "Read-only access", "You have auditor access. Changes are disabled."),
        new(UnsavedChanges, MessageSeverity.Warning, "Administration", "Unsaved changes", "You have unsaved changes."),
        new(SecretShownOnce, MessageSeverity.Warning, "Administration", "Shown only once", "Store this value now. It cannot be shown again."),

        new(FederationFailed, MessageSeverity.Error, "Federation", "Sign-in provider error", "Your organisation's sign-in provider could not complete the sign-in.", "Check the provider's client secret, redirect URI and tenant-specific authority; see the audit log."),
        new(FederationUnavailable, MessageSeverity.Error, "Federation", "Sign-in provider unavailable", "This sign-in provider is currently unavailable.", "The provider is disabled or not configured."),
        new(FederationNotProvisioned, MessageSeverity.Error, "Federation", "Account not provisioned", "Your account is not set up for this service.", "Enable just-in-time provisioning or link the user first.", 403),
        new(FederationTestFailed, MessageSeverity.Error, "Federation", "Connection test failed", "The provider's discovery document or keys could not be loaded."),
        new(FederationTestOk, MessageSeverity.Success, "Federation", "Connection works", "Discovery document and signing keys were loaded."),

        new(ApiKeyInvalid, MessageSeverity.Error, "API keys", "API key rejected", "The API key is invalid, expired or revoked.", null, 401),

        new(Unexpected, MessageSeverity.Error, "System", "Something went wrong", "We could not complete your request.", "See the server logs for the correlation ID shown with the error.", 500),
        new(RateLimited, MessageSeverity.Error, "System", "Too many requests", "Too many requests. Wait a minute and try again.", "Rate limits are per client IP; configure Sinere:KnownProxies or Sinere:KnownNetworks behind a proxy.", 429),
        new(Unavailable, MessageSeverity.Error, "System", "Service unavailable", "The service is temporarily unavailable.", null, 503),
    }.ToFrozenDictionary(m => m.Code, StringComparer.Ordinal);

    /// <summary>Maps legacy error slugs (still used internally in redirects) to dictionary codes.</summary>
    public static readonly FrozenDictionary<string, string> LegacySlugs = new Dictionary<string, string>
    {
        ["unknown_client"] = UnknownClient, ["invalid_redirect_uri"] = InvalidRedirectUri, ["invalid_request"] = InvalidRequest,
        ["request_not_supported"] = RequestNotSupported, ["expired_request"] = RequestExpired, ["federation_failed"] = FederationFailed,
        ["federation_unavailable"] = FederationUnavailable, ["access_denied"] = AccessDenied, ["session_expired"] = SessionExpired,
        ["saml_request_invalid"] = SamlRequestInvalid, ["unknown_service_provider"] = UnknownServiceProvider, ["access-denied"] = Forbidden,
    }.ToFrozenDictionary(StringComparer.Ordinal);

    public static MessageInfo Get(string? codeOrSlug)
    {
        if (codeOrSlug is not null && All.TryGetValue(codeOrSlug, out var m)) return m;
        if (codeOrSlug is not null && LegacySlugs.TryGetValue(codeOrSlug, out var c)) return All[c];
        return All[Unexpected];
    }
}
