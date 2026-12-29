using System.Security.Cryptography;
using System.Text;
using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Microsoft.IdentityModel.Tokens;
using Microsoft.AspNetCore.Http;
using QRCoder;
using OtpNet;
using CompAuthApi.Data.Context;
using CompAuthApi.Data.Models;
using CompAuthApi.Core.Dtos;
using CompAuthApi.Abstractions;
using CompAuthApi.Core.Abstractions;
using CompAuthApi.Core.Authentication;
using System.Net;
using MailKit.Security;
using MimeKit;
using MimeKit.Utils;
using MailKit.Net.Smtp;
using Org.BouncyCastle.Asn1;

namespace CompAuthApi.Endpoints
{
    public class AuthEndpoints : IEndpoints
    {
        public sealed record TransactionCode(string? Code);
        private const string SessionIdClaimType = "sessionId";
        private const string SessionCookieName = "authSessionId";
        private const string DeviceCookieName = "authDeviceId";
        private const int AbsoluteSessionMinutes = 180;
        private const int IdleSessionMinutes = 5;
        // Keep the heartbeat comfortably inside the five-minute idle window.
        // Using the same value as the idle timeout makes ordinary timer and
        // network jitter expire otherwise healthy browser sessions.
        private const int HeartbeatIntervalMinutes = 2;
        private const int DefaultMaxLoginAttempts = 5;
        private const int DefaultLockTimeoutMinutes = 120;

        public void RegisterEndpoints(WebApplication app)
        {
            var auth = app.MapGroup("/api/auth");
            auth.MapPost("/register", Register);
            auth.MapPost("/login", Login).WithMetadata(new CompanyWebAccess.AdminLogin());
            auth.MapPost("/enable-2fa", EnableTwoFactorAuthentication);
            auth.MapPost("/verify-2fa", VerifyTwoFactorAuthentication).WithMetadata(new CompanyWebAccess.AdminLogin());
            auth.MapPost("/forgot-password", ForgotPassword);
            auth.MapPost("/customer-forgot-password", CustomerForgotPassword);
            auth.MapPost("/reset-password", ResetPassword);
            auth.MapPost("/refresh-token", RefreshBrowserSession);
            auth.MapPost("/verify-initial-2fa", VerifyInitialTwoFactorSetup).WithMetadata(new CompanyWebAccess.AdminLogin());
            var company = auth.MapGroup("/company").WithMetadata(new CompanyWebAccess())
                .AddEndpointFilter(async (invocation, next) =>
                {
                    if (!await BrowserProofStore.ConsumeAsync(invocation.HttpContext))
                        return Results.Unauthorized();
                    return await next(invocation);
                });
            auth.MapPost("/browser-proof/consume", async (HttpContext http) =>
                await BrowserProofStore.ConsumeAsync(http) ? Results.NoContent() : Results.Unauthorized());
            company.MapPost("/login", Login);
            company.MapPost("/verify-2fa", VerifyTwoFactorAuthentication);
            company.MapPost("/verify-initial-2fa", VerifyInitialTwoFactorSetup);
            auth.MapPost("/logout", Logout).WithMetadata(new SessionLogout()).RequireAuthorization("requireAuthUser");
            auth.MapPost("/verify-transaction-2fa", async (HttpContext ctx, CompAuthApiDbContext db, TransactionCode dto) =>
            {
                ctx.Response.Headers.CacheControl = "no-store";
                if (!int.TryParse(ctx.User.FindFirstValue(ClaimTypes.NameIdentifier), out var id) ||
                    ctx.User.FindFirstValue("client_type") is not ("web" or "mobile"))
                    return Results.Unauthorized();
                var status = await new AuthenticatorRecoveryService(db).ConsumeTransactionCodeAsync(id, dto.Code);
                ctx.Items["SecurityEvent"] = status switch
                {
                    204 => "TX_2FA_ACCEPTED", 429 => "TX_2FA_LIMIT", _ => "TX_2FA_REJECTED"
                };
                return Results.StatusCode(status);
            }).RequireAuthorization("requireAuthUser");
            auth.MapPost("/session/heartbeat", Heartbeat).RequireAuthorization("requireAuthUser");
            auth.MapGet("/session/validate", (HttpContext context) =>
            {
                context.Response.Headers.CacheControl = "no-store";
                if (context.Request.Headers.ContainsKey("X-Company-Browser") && !context.User.HasClaim("client_type", "web"))
                    return Results.Unauthorized();
                var binding = context.Request.Headers["X-Mobile-Session"].ToString();
                if (binding.Length > 0 && (!context.User.HasClaim("client_type", "mobile") ||
                    !context.User.HasClaim("sessionId", binding))) return Results.Unauthorized();
                return Results.NoContent();
            }).RequireAuthorization("requireAuthUser");
        }

        /// <summary> User Registration </summary>
        public static async Task<IResult> Register(
            CompAuthApiDbContext db,
            RegisterDto dto)
        {
            // Check username OR email already taken:
            if (await db.Users.AnyAsync(u => u.Username == dto.Username))
                return TypedResults.BadRequest(new { Message = "Username already in use." });

            if (await db.Users.AnyAsync(u => u.Email == dto.Email))
                return TypedResults.BadRequest(new { Message = "Email already in use." });

            var hashedPassword = BCrypt.Net.BCrypt.HashPassword(dto.Password);
            var role = await db.Roles.FindAsync(dto.RoleId);
            if (role == null)
                return TypedResults.BadRequest(new { Message = "Invalid role." });

            var user = new User
            {
                Username = dto.Username,
                Email = dto.Email,
                Password = hashedPassword,
                RoleId = role.Id,
                Active = true,
                UserSecurity = new UserSecurity()
            };

            db.Users.Add(user);
            await db.SaveChangesAsync();

            return TypedResults.Ok(new { Message = "User registered.", UserId = user.Id });
        }


        /// <summary> Validate credentials and start Authenticator verification. </summary>
        public static async Task<IResult> Login(
            CompAuthApiDbContext db,
            IConfiguration config,
            IGeoFenceService geoFenceService,
            HttpContext httpContext,
            LoginDto dto,
            IDataProtectionProvider? protection = null)
        {
            var now = DateTimeOffset.UtcNow;
            var settings = await db.Settings.FirstOrDefaultAsync();
            var maxLoginAttempts = GetMaxLoginAttempts(settings);
            var lockTimeoutMinutes = GetLockTimeoutMinutes(settings);

            if (string.IsNullOrWhiteSpace(dto.Login) || string.IsNullOrWhiteSpace(dto.Password))
                return AuthError(
                    StatusCodes.Status401Unauthorized,
                    "AUTH_INVALID_CREDENTIALS",
                    "Invalid username or password.",
                    "اسم المستخدم أو كلمة المرور غير صحيحة.",
                    new { remainingAttempts = maxLoginAttempts });

            var user = await db.Users
                .Include(u => u.UserSecurity)
                .Include(u => u.Role)
                .FirstOrDefaultAsync(u =>
                    u.Email == dto.Login ||
                    u.Username == dto.Login);

            httpContext.Items["SecurityUser"] = user?.Id;
            httpContext.Items["SecurityEvent"] = "LOGIN_REJECTED";
            if (user == null || !user.Active)
            {
                return AuthError(
                    StatusCodes.Status401Unauthorized,
                    "AUTH_INVALID_CREDENTIALS",
                    "Invalid username or password.",
                    "اسم المستخدم أو كلمة المرور غير صحيحة.",
                    new { remainingAttempts = (int?)null });
            }

            user.UserSecurity ??= new UserSecurity { UserId = user.Id };

            var lockedUntil = GetLockedUntil(user.UserSecurity, lockTimeoutMinutes);
            if (lockedUntil.HasValue && now < lockedUntil.Value)
            {
                return AccountLockedError(user.UserSecurity, lockedUntil.Value, maxLoginAttempts, now);
            }

            if (user.UserSecurity.IsLocked)
            {
                ClearLockout(user.UserSecurity);
            }

            if (!BCrypt.Net.BCrypt.Verify(dto.Password, user.Password))
            {
                user.UserSecurity.LoginAttemptCount++;

                if (user.UserSecurity.LoginAttemptCount >= maxLoginAttempts)
                {
                    user.UserSecurity.IsLocked = true;
                    user.UserSecurity.LastLock = now;
                    await db.SaveChangesAsync();

                    var newLockedUntil = now.AddMinutes(lockTimeoutMinutes);
                    return AccountLockedError(user.UserSecurity, newLockedUntil, maxLoginAttempts, now);
                }

                await db.SaveChangesAsync();
                return AuthError(
                    StatusCodes.Status401Unauthorized,
                    "AUTH_INVALID_CREDENTIALS",
                    "Invalid username or password.",
                    "اسم المستخدم أو كلمة المرور غير صحيحة.",
                    new
                    {
                        remainingAttempts = Math.Max(0, maxLoginAttempts - user.UserSecurity.LoginAttemptCount),
                        maxLoginAttempts
                    });
            }

            httpContext.Items["SecurityUser"] = user.Id;
            var requestedDeviceId = GetOrCreateDeviceId(httpContext);
            var sessionAvailabilityError = await ValidateSessionAvailability(db, user.Id, requestedDeviceId, now);
            if (sessionAvailabilityError != null)
            {
                httpContext.Items["SecurityEvent"] = "CONCURRENT_SESSION_DENIED";
                return TypedResults.Ok(sessionAvailabilityError);
            }

            // A global flag must never turn a password into a full banking session.
            ClearLockout(user.UserSecurity);
            await db.SaveChangesAsync();
            httpContext.Items["SecurityEvent"] = "PASSWORD_VERIFIED";
            var passwordProof = CompanyWebAccess.NeedsProof(httpContext)
                ? CompanyWebAccess.IssuePasswordProof(httpContext, user, requestedDeviceId)
                : null;

            // Let the web server check compatibility before submitting the second factor.
            if (CompanyWebAccess.BrowserKey(httpContext) is { } verifiedKey)
                httpContext.Response.Headers["X-CG-Browser-Key"] = verifiedKey;

            if (!user.UserSecurity.IsTwoFactorEnabled)
                return TypedResults.Ok(new { RequiresTwoFactorEnable = true, DeviceId = requestedDeviceId,
                    SetupToken = await new AuthenticatorRecoveryService(db).IssueSetupAsync(user.Id), PasswordProof = passwordProof });

            var browserKey = httpContext.Request.Headers[WebAuthenticatorReenrollmentEndpoints.BrowserKeyHeader].ToString();
            var recoveryProof = protection is not null && WebAuthenticatorReenrollmentEndpoints.IsBrowserKey(browserKey)
                ? WebAuthenticatorReenrollmentEndpoints.IssueProof(protection, user.Id, dto.Login, requestedDeviceId, browserKey)
                : null;
            if (recoveryProof is not null) httpContext.Response.Headers.CacheControl = "no-store";
            return TypedResults.Ok(new
            {
                RequiresTwoFactor = true, DeviceId = requestedDeviceId, RecoveryUserId = user.Id,
                WebRecoveryProof = recoveryProof, PasswordProof = passwordProof
            });
        }

      /// <summary> Enable Google Authenticator 2FA </summary>
        /// <summary> Enable Google Authenticator 2FA and save QR code </summary>
        public static async Task<IResult> EnableTwoFactorAuthentication(
            CompAuthApiDbContext db, IQrCodeRepository qrCodeRepository, EnableTwoFactorDto dto) =>
            SetupResponse(await new AuthenticatorRecoveryService(db).PrepareSetupAsync(dto.Login, dto.SetupToken));

        // Only the mobile wrapper may call this after validating its signed,
        // password-issued setup challenge and approved-device policy.
        internal static async Task<IResult> EnableAuthorizedMobileTwoFactor(CompAuthApiDbContext db, string login) =>
            SetupResponse(await new AuthenticatorRecoveryService(db).PrepareSetupAsync(login, null, verifiedMobile: true));

        internal static IResult SetupResponse(SetupSecret? setup)
        {
            if (setup == null) return Results.Json(new { success = false,
                message = "Authenticator setup is unavailable. Sign in again or contact support to reset enrollment." }, statusCode: 400);
            var issuer = "CompAuthApi";
            var uri = $"otpauth://totp/{Uri.EscapeDataString(issuer + ":" + setup.Email)}?secret={setup.Secret}&issuer={issuer}";
            using var generator = new QRCodeGenerator();
            using var data = generator.CreateQrCode(uri, QRCodeGenerator.ECCLevel.Q);
            using var qr = new PngByteQRCode(data);
            return Results.Ok(new { SecretKey = setup.Secret,
                QrCodeImageBase64 = "data:image/png;base64," + Convert.ToBase64String(qr.GetGraphic(10)) });
        }

        public static async Task<IResult> VerifyInitialTwoFactorSetup(
            CompAuthApiDbContext db,
            IConfiguration config,
            IGeoFenceService geoFenceService,
            HttpContext httpContext,
            VerifyTwoFactorDto dto)
        {
            var user = await db.Users
            .Include(u => u.UserSecurity)
            .Include(u => u.Role)
            .FirstOrDefaultAsync(u =>
                u.Email == dto.Login
            || u.Username == dto.Login);

            if (user?.Active != true || user.UserSecurity == null)
                return TypedResults.BadRequest("User not found or 2FA not enabled.");

            httpContext.Items["SecurityUser"] = user.Id;
            var requestedDeviceId = GetOrCreateDeviceId(httpContext);
            httpContext.Items["SecurityEvent"] = "MFA_REJECTED";
            if (!CompanyWebAccess.HasPasswordProof(httpContext, user, requestedDeviceId))
                return CompanyPasswordProofError();

            if (string.IsNullOrEmpty(user.UserSecurity.TwoFactorSecretKey))
                return TypedResults.BadRequest("2FA secret key is missing.");

            bool isValidOtp = await new AuthenticatorRecoveryService(db).ConsumeLoginCodeAsync(user.Id, dto.Token, initial: true);

            if (!isValidOtp)
                return TypedResults.BadRequest("Invalid OTP. Please scan and try again.");

            var now = DateTimeOffset.UtcNow;
            var sessionAvailabilityError = await ValidateSessionAvailability(db, user.Id, requestedDeviceId, now);
            if (sessionAvailabilityError != null)
            {
                httpContext.Items["SecurityEvent"] = "CONCURRENT_SESSION_DENIED";
                return TypedResults.Ok(sessionAvailabilityError);
            }

            var geoFenceEvaluation = await EvaluateGeoFenceAsync(db, geoFenceService, user, httpContext, now);
            if (geoFenceEvaluation.Error != null)
                return TypedResults.Ok(geoFenceEvaluation.Error);

            return await FinishSignInAsync(db, config, geoFenceService, geoFenceEvaluation, httpContext, user,
                requestedDeviceId, user.UserSecurity.TwoFactorSecretKey, enroll: true);
        }

        public static async Task<IResult> VerifyTwoFactorAuthentication(
            CompAuthApiDbContext db,
            IConfiguration config,
            IGeoFenceService geoFenceService,
            HttpContext httpContext,
            VerifyTwoFactorDto dto)
        {
            var user = await db.Users
                .Include(u => u.UserSecurity)
                .Include(u => u.Role)
                .FirstOrDefaultAsync(u =>
                    u.Email == dto.Login
                || u.Username == dto.Login);

            if (user?.Active != true || user.UserSecurity?.IsTwoFactorEnabled != true)
                return TypedResults.BadRequest("2FA is not enabled for this user.");

            httpContext.Items["SecurityUser"] = user.Id;
            var requestedDeviceId = GetOrCreateDeviceId(httpContext);
            httpContext.Items["SecurityEvent"] = "MFA_REJECTED";
            if (!CompanyWebAccess.HasPasswordProof(httpContext, user, requestedDeviceId))
                return CompanyPasswordProofError();

            var verifiedSecret = user.UserSecurity.TwoFactorSecretKey;
            if (string.IsNullOrEmpty(verifiedSecret))
                return TypedResults.BadRequest("2FA secret key is missing.");

            bool isValidOtp = await new AuthenticatorRecoveryService(db).ConsumeLoginCodeAsync(user.Id, dto.Token, initial: false);

            if (!isValidOtp)
                return TypedResults.BadRequest("Invalid OTP. Please try again.");

            var now = DateTimeOffset.UtcNow;
            var sessionAvailabilityError = await ValidateSessionAvailability(db, user.Id, requestedDeviceId, now);
            if (sessionAvailabilityError != null)
            {
                httpContext.Items["SecurityEvent"] = "CONCURRENT_SESSION_DENIED";
                return TypedResults.Ok(sessionAvailabilityError);
            }

            var geoFenceEvaluation = await EvaluateGeoFenceAsync(db, geoFenceService, user, httpContext, now);
            if (geoFenceEvaluation.Error != null)
                return TypedResults.Ok(geoFenceEvaluation.Error);

            return await FinishSignInAsync(db, config, geoFenceService, geoFenceEvaluation, httpContext, user,
                requestedDeviceId, verifiedSecret);
        }

        private static IResult CompanyPasswordProofError() => TypedResults.Json(BuildAuthError(
            401, "AUTH_COMPANY_PROOF_REQUIRED", "Sign in again to verify your authenticator.",
            "سجّل الدخول مرة أخرى للتحقق من تطبيق المصادقة.", null), statusCode: 401);

        private static async Task<IResult> FinishSignInAsync(
            CompAuthApiDbContext db, IConfiguration config, IGeoFenceService geoFenceService,
            GeoFenceEvaluationDto geoFenceEvaluation, HttpContext context, User user, string deviceId,
            string? verifiedSecret = null, bool enroll = false)
        {
            var mobile = MobileAuthEndpoints.IsCompanySignIn(context);
            var admin = context.GetEndpoint()?.Metadata.GetMetadata<CompanyWebAccess.AdminLogin>() != null;
            if (!mobile && !CompanyWebAccess.NeedsProof(context)) return CompanyPasswordProofError();
            var decision = await CompanyWebAccess.ReadAsync(context, config, user);
            if (admin && decision is { Status: not "approved" }) return Results.StatusCode(403);
            if (decision is null || (!admin && decision.Status == "approved" && decision.Profile is null))
                return TypedResults.Json(BuildAuthError(503, "AUTH_COMPANY_STATUS_UNAVAILABLE",
                    "We could not check your company status. Please try signing in again.",
                    "تعذر التحقق من حالة الشركة. يرجى محاولة تسجيل الدخول مرة أخرى.", null), statusCode: 503);

            // Recheck the account and session while holding the database transaction.
            // The status lookup itself takes place before any session can be created.
            return await db.Database.CreateExecutionStrategy().ExecuteAsync(async Task<IResult> () =>
            {
                db.ChangeTracker.Clear();
                await using var transaction = await db.Database.BeginTransactionAsync(System.Data.IsolationLevel.Serializable);
                var current = await db.Users.Include(u => u.UserSecurity).Include(u => u.Role)
                    .SingleOrDefaultAsync(u => u.Id == user.Id, context.RequestAborted);
                if (current?.Active != true || current.Password != user.Password ||
                    (verifiedSecret is not null &&
                        (current.UserSecurity?.TwoFactorSecretKey != verifiedSecret ||
                         current.UserSecurity.IsTwoFactorEnabled == enroll)))
                    return CompanyPasswordProofError();

                var now = DateTimeOffset.UtcNow;
                var sessionError = await ValidateSessionAvailability(db, user.Id, deviceId, now);
                if (sessionError is not null) return TypedResults.Ok(sessionError);

                current.UserSecurity ??= new UserSecurity { UserId = current.Id };
                if (enroll) current.UserSecurity.IsTwoFactorEnabled = true;
                ClearLockout(current.UserSecurity);
                if (decision.Status != "approved")
                {
                    await db.SaveChangesAsync(context.RequestAborted);
                    await transaction.CommitAsync(context.RequestAborted);
                    context.Items["SecurityEvent"] = "COMPANY_ACCESS_RESTRICTED";
                    if (mobile) return TypedResults.Ok(new { companyBlock = new { decision.Status, decision.Message } });
                    return TypedResults.Ok(new
                    {
                        CompanyAccess = decision, DeviceId = deviceId,
                        CompletionToken = CompanyWebAccess.IssueCompletionToken(config, user, decision, CompanyWebAccess.BrowserKey(context))
                    });
                }

                var session = await CreateSessionAndTokenResponse(db, config, geoFenceService, geoFenceEvaluation,
                    context, current, deviceId, now);
                await transaction.CommitAsync(context.RequestAborted);
                if (mobile || admin) return TypedResults.Ok(session);
                return TypedResults.Ok(session with { CompanyAccess = decision });
            });
        }

        /// <summary> Forgot Password (Request Password Reset) </summary>
        private static Task<IResult> LegacyRecoveryDisabled() => Task.FromResult<IResult>(Results.Json(new {
            success = false, code = "authenticator_recovery_required",
            message = "Use password recovery on the updated website with your username or email and authenticator code."
        }, statusCode: 410));

        public static Task<IResult> ForgotPassword(CompAuthApiDbContext db, ForgotPasswordDto dto) => LegacyRecoveryDisabled();
        public static Task<IResult> CustomerForgotPassword(CompAuthApiDbContext db, ForgotPasswordDto dto) => LegacyRecoveryDisabled();
        public static Task<IResult> ResetPassword(CompAuthApiDbContext db, ResetPasswordDto dto) => LegacyRecoveryDisabled();

        public static async Task<IResult> Logout(CompAuthApiDbContext db, HttpContext httpContext)
        {
            var sessionId = httpContext.User.FindFirstValue(SessionIdClaimType);
            if (!int.TryParse(httpContext.User.FindFirstValue(ClaimTypes.NameIdentifier), out var userId) ||
                !IsSafeToken(sessionId))
                return Results.Unauthorized();

            var ended = await EndSessionAsync(db, userId, sessionId!);
            if (!ended) return Results.NotFound();
            httpContext.Items["SecurityEvent"] = "LOGOUT_CONFIRMED";
            var cookies = new CookieOptions { Path = "/", Secure = true, SameSite = SameSiteMode.None };
            foreach (var name in new[] { "accessToken", "refreshToken", "kycToken", SessionCookieName })
                httpContext.Response.Cookies.Delete(name, cookies);
            return Results.Ok(new { success = true });
        }

        // Only a session just issued by this sign-in may be compensated if device binding fails.
        internal static async Task UndoMobileSignInAsync(CompAuthApiDbContext db, IResult result)
        {
            if (result is not IValueHttpResult { Value: SessionTokenResponse session }) return;
            db.ChangeTracker.Clear();
            var userId = await db.UserSessions.AsNoTracking()
                .Where(s => s.SessionId == session.SessionId && s.DeviceId == session.DeviceId)
                .Select(s => (int?)s.UserId).SingleOrDefaultAsync();
            if (userId.HasValue) await EndSessionAsync(db, userId.Value, session.SessionId);
        }

        private static Task<bool> EndSessionAsync(CompAuthApiDbContext db, int userId, string sessionId) =>
            db.Database.CreateExecutionStrategy().ExecuteAsync(async () =>
            {
                await using var transaction = await db.Database.BeginTransactionAsync(System.Data.IsolationLevel.Serializable);
                var ownedSession = db.UserSessions.Where(s => s.SessionId == sessionId && s.UserId == userId);
                var session = await ownedSession.AsNoTracking().SingleOrDefaultAsync();
                if (session is null) return false;
                if (session.LoggedOutAt is not null && session.RefreshToken is null) return true;

                var now = DateTimeOffset.UtcNow;
                await ownedSession.ExecuteUpdateAsync(s => s
                    .SetProperty(row => row.IsActive, false)
                    .SetProperty(row => row.LoggedOutAt, session.LoggedOutAt ?? now)
                    .SetProperty(row => row.RevokedAt, now)
                    .SetProperty(row => row.RevocationReason, "logout")
                    .SetProperty(row => row.RefreshTokenHash, (string?)null)
                    .SetProperty(row => row.RefreshToken, (string?)null));
                await db.UserSecurities.Where(u => u.UserId == userId && u.RefreshToken == session.RefreshToken)
                    .ExecuteUpdateAsync(s => s.SetProperty(u => u.LastLogout, now)
                        .SetProperty(u => u.RefreshToken, (string?)null)
                        .SetProperty(u => u.RefreshTokenExpiry, (DateTimeOffset?)null));
                await transaction.CommitAsync();
                return true;
            });

        public static async Task<IResult> Heartbeat(CompAuthApiDbContext db, HttpContext httpContext)
        {
            var sessionId = GetSessionId(httpContext);
            if (string.IsNullOrWhiteSpace(sessionId))
            {
                return AuthError(
                    StatusCodes.Status401Unauthorized,
                    "AUTH_SESSION_MISSING",
                    "Authentication session is missing.",
                    "جلسة المصادقة غير موجودة.",
                    null);
            }

            var now = DateTimeOffset.UtcNow;
            var session = await db.UserSessions.FirstOrDefaultAsync(s => s.SessionId == sessionId);
            if (session == null || !IsSessionActive(session, now))
            {
                if (session != null && session.IsActive)
                {
                    session.IsActive = false;
                    await db.SaveChangesAsync();
                }

                return AuthError(
                    StatusCodes.Status401Unauthorized,
                    "AUTH_SESSION_EXPIRED",
                    "Authentication session expired.",
                    "انتهت صلاحية جلسة المصادقة.",
                    null);
            }

            session.LastSeenAt = now;
            var address = GetClientIp(httpContext);
            if (session.LastIpAddress != address) httpContext.Items["SecurityEvent"] = "SESSION_ADDRESS_CHANGED";
            session.LastIpAddress = address;
            await db.SaveChangesAsync();

            return TypedResults.Ok(new
            {
                Success = true,
                SessionId = session.SessionId,
                LastSeenAt = session.LastSeenAt,
                SessionExpiresAt = session.ExpiresAt,
                HeartbeatIntervalMinutes
            });
        }

        private static async Task<SessionTokenResponse> CreateSessionAndTokenResponse(
            CompAuthApiDbContext db,
            IConfiguration config,
            IGeoFenceService geoFenceService,
            GeoFenceEvaluationDto geoFenceEvaluation,
            HttpContext httpContext,
            User user,
            string deviceId,
            DateTimeOffset now)
        {
            user.UserSecurity ??= new UserSecurity { UserId = user.Id };

            var refreshToken = GenerateRefreshToken();
            var session = new UserSession
            {
                UserId = user.Id,
                SessionId = Guid.NewGuid().ToString("N"),
                DeviceId = deviceId,
                BrowserKeyHash = CompanyWebAccess.BrowserKey(httpContext),
                RefreshTokenHash = AccessKeys.Digest(refreshToken),
                MfaVerifiedAt = now,
                ClientType = MobileAuthEndpoints.IsCompanySignIn(httpContext) ? "mobile" :
                    CompanyWebAccess.AppliesTo(httpContext) ? "web" : "admin",
                LastIpAddress = GetClientIp(httpContext),
                IpAddress = GetClientIp(httpContext),
                UserAgent = TrimToLength(httpContext.Request.Headers.UserAgent.ToString(), 512),
                LastSeenAt = now,
                ExpiresAt = now.AddMinutes(AbsoluteSessionMinutes),
                IsActive = true,
                CreatedAt = now,
                UpdatedAt = now
            };

            if (!await db.UserSessions.AnyAsync(s => s.DeviceId == deviceId && s.UserId == user.Id))
                db.SecurityAuditEvents.Add(new SecurityAuditEvent {
                    UserId = user.Id, EventType = "NEW_DEVICE", SessionCorrelationId = AccessKeys.Digest(session.SessionId),
                    CorrelationId = httpContext.Items["AuditTrace"] as string
                });
            db.UserSessions.Add(session);
            await geoFenceService.RecordLoginEventAsync(user, geoFenceEvaluation, now, true, session.SessionId);

            ClearLockout(user.UserSecurity);
            user.UserSecurity.LastLogin = now;
            user.UserSecurity.RefreshToken = null;
            user.UserSecurity.RefreshTokenExpiry = null;
            httpContext.Items["SecurityUser"] = user.Id;
            httpContext.Items["SecurityEvent"] = "SESSION_CREATED";
            httpContext.Items["SecuritySession"] = AccessKeys.Digest(session.SessionId);
            db.SecurityAuditEvents.Add(new SecurityAuditEvent {
                EventType = "MFA_VERIFIED", UserId = user.Id, SessionCorrelationId = AccessKeys.Digest(session.SessionId),
                CorrelationId = httpContext.Items["AuditTrace"] as string ?? httpContext.TraceIdentifier
            });
            await db.SaveChangesAsync();
            var accessToken = GenerateJwtTokenForCompAuthApi(user, config, session, db);
            const string kycToken = "";

            return new SessionTokenResponse(
                accessToken,
                refreshToken,
                kycToken,
                session.SessionId,
                session.DeviceId,
                session.ExpiresAt,
                HeartbeatIntervalMinutes,
                geoFenceEvaluation.ShouldExposeDebugClientIp ? geoFenceEvaluation.DebugClientIp : null);
        }

        private static async Task<GeoFenceEvaluationDto> EvaluateGeoFenceAsync(
            CompAuthApiDbContext db,
            IGeoFenceService geoFenceService,
            User user,
            HttpContext httpContext,
            DateTimeOffset now)
        {
            var evaluation = await geoFenceService.EvaluateLoginAsync(user, httpContext, now);
            if (!evaluation.IsAllowed && evaluation.Error != null)
            {
                await geoFenceService.RecordLoginEventAsync(
                    user,
                    evaluation,
                    now,
                    false,
                    failureCode: evaluation.FailureCode,
                    failureReason: evaluation.FailureReason);
                await db.SaveChangesAsync();
            }

            return evaluation;
        }

        private static async Task<AuthApiErrorResponseDto?> ValidateSessionAvailability(
            CompAuthApiDbContext db,
            int userId,
            string deviceId,
            DateTimeOffset now)
        {
            await DeactivateExpiredSessions(db, now);

            var activeDeviceSession = await db.UserSessions
                .AsNoTracking()
                .FirstOrDefaultAsync(s =>
                    s.DeviceId == deviceId &&
                    s.IsActive &&
                    s.LoggedOutAt == null &&
                    s.ExpiresAt > now &&
                    s.LastSeenAt > now.AddMinutes(-IdleSessionMinutes));

            if (activeDeviceSession != null && activeDeviceSession.UserId != userId)
            {
                return BuildAuthError(
                    StatusCodes.Status409Conflict,
                    "AUTH_DEVICE_SESSION_ACTIVE",
                    "Another user is already signed in on this browser. Please logout first.",
                    "يوجد مستخدم آخر مسجل الدخول على هذا المتصفح. يرجى تسجيل الخروج أولا.",
                    new
                    {
                        lastSeenAt = activeDeviceSession.LastSeenAt,
                        sessionExpiresAt = activeDeviceSession.ExpiresAt
                    });
            }

            var activeUserSession = await db.UserSessions
                .AsNoTracking()
                .FirstOrDefaultAsync(s =>
                    s.UserId == userId &&
                    s.IsActive &&
                    s.LoggedOutAt == null &&
                    s.ExpiresAt > now &&
                    s.LastSeenAt > now.AddMinutes(-IdleSessionMinutes));

            if (activeUserSession != null)
            {
                return BuildAuthError(
                    StatusCodes.Status409Conflict,
                    "AUTH_USER_SESSION_ACTIVE",
                    "This user already has an active login session. Please logout from the active session or wait for it to expire.",
                    "هذا المستخدم لديه جلسة دخول نشطة بالفعل. يرجى تسجيل الخروج من الجلسة النشطة أو الانتظار حتى تنتهي.",
                    new
                    {
                        lastSeenAt = activeUserSession.LastSeenAt,
                        sessionExpiresAt = activeUserSession.ExpiresAt,
                        idleTimeoutMinutes = IdleSessionMinutes
                    });
            }

            return null;
        }

        private static async Task DeactivateExpiredSessions(CompAuthApiDbContext db, DateTimeOffset now)
        {
            var cutoff = now.AddMinutes(-IdleSessionMinutes);
            var expiredSessions = await db.UserSessions
                .Where(s =>
                    s.IsActive &&
                    s.LoggedOutAt == null &&
                    (s.ExpiresAt <= now || s.LastSeenAt <= cutoff))
                .ToListAsync();

            foreach (var session in expiredSessions)
            {
                session.IsActive = false;
                session.RefreshTokenHash = null;
                session.RevokedAt = now;
                session.RevocationReason = "expired";
            }

            if (expiredSessions.Count > 0)
                await db.SaveChangesAsync();
        }

        private static bool IsSessionActive(UserSession session, DateTimeOffset now)
        {
            return session.IsActive &&
                   session.LoggedOutAt == null &&
                   session.ExpiresAt > now &&
                   session.LastSeenAt > now.AddMinutes(-IdleSessionMinutes);
        }

        private static string GetOrCreateDeviceId(HttpContext httpContext)
        {
            var rawDeviceId = httpContext.GetEndpoint()?.Metadata.GetMetadata<CompanyWebAccess.AdminLogin>() is not null
                ? httpContext.Request.Headers["X-Auth-Device"].ToString()
                : httpContext.Request.Cookies[DeviceCookieName];
            return IsSafeToken(rawDeviceId) ? rawDeviceId! : Guid.NewGuid().ToString("N");
        }

        private static string? GetSessionId(HttpContext httpContext)
        {
            var sessionClaim = httpContext.User.FindFirst(SessionIdClaimType)?.Value;
            if (IsSafeToken(sessionClaim)) return sessionClaim;

            return null;
        }

        internal static bool IsSafeToken(string? value)
        {
            return !string.IsNullOrWhiteSpace(value) &&
                   value.Length <= 64 &&
                   value.All(c => char.IsLetterOrDigit(c) || c == '-' || c == '_');
        }

        private static string? GetClientIp(HttpContext httpContext)
        {
            return httpContext.Items["VerifiedClientIp"] as string ??
                httpContext.Connection.RemoteIpAddress?.ToString();
        }

        private static string? TrimToLength(string? value, int maxLength)
        {
            if (string.IsNullOrWhiteSpace(value)) return null;
            return value.Length <= maxLength ? value : value[..maxLength];
        }

        private static int GetMaxLoginAttempts(Settings? settings)
        {
            return settings?.MaxLoginAttempts > 0 ? settings.MaxLoginAttempts : DefaultMaxLoginAttempts;
        }

        private static int GetLockTimeoutMinutes(Settings? settings)
        {
            return settings?.LockTimeoutMinutes > 0 ? settings.LockTimeoutMinutes : DefaultLockTimeoutMinutes;
        }

        private static DateTimeOffset? GetLockedUntil(UserSecurity security, int lockTimeoutMinutes)
        {
            if (!security.IsLocked || security.LastLock == null) return null;
            return security.LastLock.Value.AddMinutes(lockTimeoutMinutes);
        }

        private static void ClearLockout(UserSecurity security)
        {
            security.IsLocked = false;
            security.LoginAttemptCount = 0;
            security.LastLock = null;
        }

        private static IResult AccountLockedError(
            UserSecurity security,
            DateTimeOffset lockedUntil,
            int maxLoginAttempts,
            DateTimeOffset now)
        {
            return AuthError(
                StatusCodes.Status423Locked,
                "AUTH_ACCOUNT_LOCKED",
                "Account is temporarily locked due to too many failed login attempts.",
                "تم قفل الحساب مؤقتا بسبب كثرة محاولات تسجيل الدخول الخاطئة.",
                new
                {
                    lockedUntil,
                    remainingMinutes = Math.Max(0, Math.Ceiling((lockedUntil - now).TotalMinutes)),
                    loginAttemptCount = security.LoginAttemptCount,
                    maxLoginAttempts
                });
        }

        private static IResult AuthError(
            int status,
            string code,
            string messageEn,
            string messageAr,
            object? details)
        {
            return TypedResults.Ok(BuildAuthError(status, code, messageEn, messageAr, details));
        }

        private static AuthApiErrorResponseDto BuildAuthError(
            int status,
            string code,
            string messageEn,
            string messageAr,
            object? details)
        {
            return new AuthApiErrorResponseDto
            {
                Success = false,
                Status = status,
                Code = code,
                Message = messageEn,
                MessageEn = messageEn,
                MessageAr = messageAr,
                Details = details
            };
        }

        private static string GenerateJwtTokenForCompAuthApi(User user, IConfiguration config, UserSession session, CompAuthApiDbContext db)
        {
            var now = DateTime.UtcNow;
            var login = db.ChangeTracker.Entries<UserLoginEvent>()
                .FirstOrDefault(e => e.Entity.SessionId == session.SessionId)?.Entity.Id;
            var claims = new List<Claim>
            {
                new(ClaimTypes.NameIdentifier, user.Id.ToString()),
                new("sub", user.Id.ToString()),
                new(ClaimTypes.Email, user.Email),
                new(ClaimTypes.Role, user.Role?.TitleLT ?? "Unassigned"),
                new(ClaimTypes.GroupSid, user.BranchId ?? ""),
                new(SessionIdClaimType, session.SessionId),
                new("sid", session.SessionId),
                new("device_ref", AccessKeys.Digest(session.DeviceId)),
                new("client_type", session.ClientType!),
                new("mfa", "totp"), new("amr", "otp"), new("token_use","access"),
                new("auth_time", session.MfaVerifiedAt!.Value.ToUnixTimeSeconds().ToString(), ClaimValueTypes.Integer64),
                new("jti", Guid.NewGuid().ToString("N"))
            };
            if (session.BrowserKeyHash != null) claims.Add(new Claim("browser_key", session.BrowserKeyHash));
            if (login.HasValue) claims.Add(new Claim("login_event", login.Value.ToString()));
            var expires = now.AddMinutes(Math.Clamp(config.GetValue("AuthenticationSecurity:AccessTokenLifetimeMinutes", 5), 1, 5));
            var handler = new JwtSecurityTokenHandler();
            return handler.WriteToken(handler.CreateToken(new SecurityTokenDescriptor
            {
                TokenType = "at+jwt", Subject = new ClaimsIdentity(claims), IssuedAt = now, NotBefore = now,
                Expires = expires < session.ExpiresAt.UtcDateTime ? expires : session.ExpiresAt.UtcDateTime,
                Issuer = config["Jwt:Issuer"], Audience = config["Jwt:Audience"],
                SigningCredentials = AccessKeys.Signer(config)
            }));
        }

        private static async Task<IResult> RefreshBrowserSession(CompAuthApiDbContext db, IConfiguration config,
            HttpContext context, [FromBody] RefreshTokenRequestDto dto)
        {
            // An expired access token can only prove the matching session during refresh.
            // Normal authorization always validates expiry. Never take the binding from browser JSON.
            var header = context.Request.Headers.Authorization.ToString();
            if (!header.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
                return Results.Unauthorized();
            try
            {
                var principal = new JwtSecurityTokenHandler().ValidateToken(header[7..], new TokenValidationParameters {
                    ValidIssuer = config["Jwt:Issuer"], ValidAudience = config["Jwt:Audience"],
                    ValidTypes = new[] { "at+jwt" }, ValidAlgorithms = new[] { SecurityAlgorithms.RsaSha256 },
                    IssuerSigningKey = AccessKeys.Signer(config).Key, ValidateIssuerSigningKey = true,
                    ValidateLifetime = false
                }, out _);
                var sid = principal.FindFirst("sessionId")?.Value;
                if (!Guid.TryParseExact(sid, "N", out _) || principal.FindFirst("client_type")?.Value is not ("admin" or "web"))
                    return Results.Unauthorized();
                if (principal.HasClaim("client_type", "web"))
                {
                    var key = principal.FindFirst("browser_key")?.Value;
                    if (string.IsNullOrEmpty(key) || !await BrowserProofStore.ConsumeAsync(context, key, refresh: true))
                        return Results.Unauthorized();
                }
                return await RefreshToken(db, config, dto, sid, mobile: false, context);
            }
            catch (Exception ex) when (ex is SecurityTokenException or ArgumentException)
            {
                return Results.Unauthorized();
            }
        }

        public static async Task<IResult> RefreshToken(
            CompAuthApiDbContext db,
            IConfiguration config,
            [FromBody] RefreshTokenRequestDto dto, string? binding = null, bool mobile = false, HttpContext? audit = null)
        {
            if (dto is null || string.IsNullOrWhiteSpace(dto.RefreshToken))
                return TypedResults.BadRequest("Refresh token is missing.");

            return await db.Database.CreateExecutionStrategy().ExecuteAsync(async Task<IResult> () =>
            {
                await using var transaction = await db.Database.BeginTransactionAsync(System.Data.IsolationLevel.Serializable);
                var now = DateTimeOffset.UtcNow;
                var hash = AccessKeys.Digest(dto.RefreshToken);
                var session = await db.UserSessions.AsNoTracking()
                    .Include(s => s.User).ThenInclude(u => u!.Role)
                    .Include(s => s.User).ThenInclude(u => u!.UserSecurity)
                    .SingleOrDefaultAsync(s => s.RefreshTokenHash == hash);
                if (session == null)
                {
                    var used = await db.ConsumedRefreshTokens.AsNoTracking().SingleOrDefaultAsync(x => x.Hash == hash);
                    if (used != null && used.ExpiresAt > now)
                    {
                        if (audit != null)
                            audit.RequestServices.GetRequiredService<ILoggerFactory>().CreateLogger("SecurityAudit")
                                .LogWarning("Refresh credential reuse detected for session row {RowId}", used.SessionRowId);
                        var previous = await db.UserSessions.AsNoTracking().SingleAsync(x => x.Id == used.SessionRowId);
                        await db.UserSessions.Where(x => x.Id == used.SessionRowId && x.IsActive)
                            .ExecuteUpdateAsync(update => update.SetProperty(x => x.IsActive, false)
                                .SetProperty(x => x.RefreshTokenHash, (string?)null)
                                .SetProperty(x => x.RevokedAt, now)
                                .SetProperty(x => x.RevocationReason, "refresh_reuse"));
                        db.SecurityAuditEvents.Add(new SecurityAuditEvent {
                            UserId = previous.UserId, EventType = "TOKEN_REUSE_DETECTED", CorrelationId = audit?.Items["AuditTrace"] as string,
                            SessionCorrelationId = AccessKeys.Digest(previous.SessionId)
                        });
                        await db.SaveChangesAsync();
                        await transaction.CommitAsync();
                    }
                    return TypedResults.Unauthorized();
                }
                if (session.SessionId != binding || (session.ClientType == "mobile") != mobile)
                    return TypedResults.Unauthorized();
                if (audit != null)
                {
                    audit.Items["SecurityUser"] = session.UserId;
                    audit.Items["SecuritySession"] = AccessKeys.Digest(session.SessionId);
                }
                if (session.User?.Active != true || session.User.UserSecurity?.IsTwoFactorEnabled != true ||
                    session.MfaVerifiedAt == null || session.RevokedAt != null || !IsSessionActive(session, now))
                    return TypedResults.Unauthorized();

                var refreshToken = GenerateRefreshToken();
                var replacement = AccessKeys.Digest(refreshToken);
                // Rotation never counts as human activity.
                var changed = await db.UserSessions.Where(x => x.Id == session.Id && x.IsActive && x.RefreshTokenHash == hash)
                    .ExecuteUpdateAsync(update => update.SetProperty(x => x.RefreshTokenHash, replacement));
                if (changed != 1) return TypedResults.Unauthorized();
                db.ConsumedRefreshTokens.Add(new ConsumedRefreshToken {
                    Hash = hash, SessionRowId = session.Id, ExpiresAt = session.ExpiresAt
                });
                db.SecurityAuditEvents.Add(new SecurityAuditEvent {
                    UserId = session.UserId, EventType = "TOKEN_REFRESHED", CorrelationId = audit?.Items["AuditTrace"] as string,
                    SessionCorrelationId = AccessKeys.Digest(session.SessionId)
                });
                await db.UserLoginEvents.Where(x => x.SessionId == session.SessionId && x.UserId == session.UserId && x.IsSuccessful)
                    .LoadAsync();
                var accessToken = GenerateJwtTokenForCompAuthApi(session.User, config, session, db);
                await db.SaveChangesAsync();
                await transaction.CommitAsync();

                return TypedResults.Ok(new
                {
                    AccessToken = accessToken,
                    RefreshToken = refreshToken,
                    session.SessionId,
                    session.DeviceId,
                    SessionExpiresAt = session.ExpiresAt,
                    HeartbeatIntervalMinutes
                });
            });
        }

        private static async Task<bool> VerifyRecaptcha(string secretKey, string recaptchaToken)
        {
            using var client = new HttpClient();
            var response = await client.PostAsync(
                $"https://www.google.com/recaptcha/api/siteverify?secret={secretKey}&response={recaptchaToken}",
                null);

            var jsonResponse = await response.Content.ReadAsStringAsync();
            var result = System.Text.Json.JsonSerializer.Deserialize<RecaptchaResponse>(jsonResponse);
            return result?.Success ?? false;
        }

        private sealed record SessionTokenResponse(
            string AccessToken,
            string RefreshToken,
            string KycToken,
            string SessionId,
            string DeviceId,
            DateTimeOffset SessionExpiresAt,
            int HeartbeatIntervalMinutes,
            GeoFenceDebugInfoDto? DebugClientIp)
        {
            public CompanyWebAccess.Decision? CompanyAccess { get; init; }
        }

        private class RecaptchaResponse
        {
            public bool Success { get; set; }
            public double Score { get; set; }
            public string? Action { get; set; }
            public string[]? ErrorCodes { get; set; }
        }

        public static async Task<IResult> GetRecaptchaSettings(CompAuthApiDbContext db)
        {
            var settings = await db.Settings.FirstOrDefaultAsync();
            return settings != null
                ? TypedResults.Ok(new { SiteKey = settings.RecaptchaSiteKey })
                : TypedResults.NotFound("No settings found.");
        }

        private static string GenerateRefreshToken()
        {
            var randomNumber = new byte[32];
            using var rng = RandomNumberGenerator.Create();
            rng.GetBytes(randomNumber);
            return Convert.ToBase64String(randomNumber);
        }

    }
}
