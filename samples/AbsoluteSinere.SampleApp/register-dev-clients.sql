-- Registers the sample relying parties in a DEVELOPMENT database. Idempotent.
-- sqlcmd -S <server> -d AbsoluteSinereDevDb -E -C -i samples/AbsoluteSinere.SampleApp/register-dev-clients.sql
SET NOCOUNT ON;
SET XACT_ABORT ON;
SET QUOTED_IDENTIFIER ON;
BEGIN TRANSACTION;

DECLARE @apps TABLE ([Key] nvarchar(1), Name nvarchar(200), ClientId nvarchar(200), Qr bit);
INSERT INTO @apps VALUES (N'a', N'Sample App A', N'sample_app_a', 1), (N'b', N'Sample App B', N'sample_app_b', 0);

INSERT INTO sinere.Applications (Id, Name, Kind, Status, QrLoginEnabled, CreatedAt, UpdatedAt, AccessTokenEncryptionEnabled)
SELECT NEWID(), a.Name, N'Oidc', N'Active', a.Qr, SYSDATETIMEOFFSET(), SYSDATETIMEOFFSET(), 0
FROM @apps a WHERE NOT EXISTS (SELECT 1 FROM sinere.Applications x WHERE x.Name = a.Name);

INSERT INTO sinere.OAuthClients (Id, ApplicationId, ClientId, DisplayName, ClientType, Status, AllowedGrantTypes, RedirectUris,
    PostLogoutRedirectUris, AllowedScopes, RequirePkce, IncludeRolesInTokens, DeviceCodeTrusted, CreatedAt, UpdatedAt, IdTokenEncryptionEnabled)
SELECT NEWID(), ap.Id, a.ClientId, a.Name, N'Public', N'Active', N'authorization_code',
    N'https://localhost:5101/signin-oidc-' + a.[Key], N'https://localhost:5101/signout-callback-oidc-' + a.[Key],
    N'openid profile email', 1, 1, 0, SYSDATETIMEOFFSET(), SYSDATETIMEOFFSET(), 0
FROM @apps a JOIN sinere.Applications ap ON ap.Name = a.Name
WHERE NOT EXISTS (SELECT 1 FROM sinere.OAuthClients c WHERE c.ClientId = a.ClientId);

-- Device (TV / CLI) client: public, device_code grant only, no redirect URIs.
IF NOT EXISTS (SELECT 1 FROM sinere.Applications WHERE Name = N'Sample Device')
    INSERT INTO sinere.Applications (Id, Name, Kind, Status, QrLoginEnabled, CreatedAt, UpdatedAt, AccessTokenEncryptionEnabled)
    VALUES (NEWID(), N'Sample Device', N'Oidc', N'Active', 0, SYSDATETIMEOFFSET(), SYSDATETIMEOFFSET(), 0);
IF NOT EXISTS (SELECT 1 FROM sinere.OAuthClients WHERE ClientId = N'sample_device')
    INSERT INTO sinere.OAuthClients (Id, ApplicationId, ClientId, DisplayName, ClientType, Status, AllowedGrantTypes, RedirectUris,
        PostLogoutRedirectUris, AllowedScopes, RequirePkce, IncludeRolesInTokens, DeviceCodeTrusted, CreatedAt, UpdatedAt, IdTokenEncryptionEnabled)
    SELECT NEWID(), Id, N'sample_device', N'Sample Device', N'Public', N'Active', N'urn:ietf:params:oauth:grant-type:device_code', N'', N'',
        N'openid profile email', 1, 1, 0, SYSDATETIMEOFFSET(), SYSDATETIMEOFFSET(), 0
    FROM sinere.Applications WHERE Name = N'Sample Device';

COMMIT;
SELECT c.ClientId, c.RedirectUris, ap.QrLoginEnabled FROM sinere.OAuthClients c JOIN sinere.Applications ap ON ap.Id = c.ApplicationId WHERE c.ClientId LIKE N'sample[_]%';
