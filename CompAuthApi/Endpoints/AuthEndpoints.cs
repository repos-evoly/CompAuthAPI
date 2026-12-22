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
            auth.MapPost("/login", Login);
            auth.MapPost("/enable-2fa", EnableTwoFactorAuthentication);
            auth.MapPost("/verify-2fa", VerifyTwoFactorAuthentication);
            auth.MapPost("/forgot-password", ForgotPassword);
            auth.MapPost("/customer-forgot-password", CustomerForgotPassword);
            auth.MapPost("/reset-password", ResetPassword);
            auth.MapPost("/refresh-token", RefreshToken);
            auth.MapPost("/verify-initial-2fa", VerifyInitialTwoFactorSetup);
            var company = auth.MapGroup("/company").WithMetadata(new CompanyWebAccess());
            company.MapPost("/login", Login);
            company.MapPost("/verify-2fa", VerifyTwoFactorAuthentication);
            company.MapPost("/verify-initial-2fa", VerifyInitialTwoFactorSetup);
            auth.MapPost("/logout", Logout).WithMetadata(new SessionLogout()).RequireAuthorization("requireAuthUser");
            auth.MapPost("/session/heartbeat", Heartbeat).RequireAuthorization("requireAuthUser");
            auth.MapGet("/session/validate", (HttpContext context) =>
            {
                context.Response.Headers.CacheControl = "no-store";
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


        /// <summary> Login with JWT </summary>
        /// Ask Mr ismat about Login and 2fa logic cases like if settings table has 2fa off but user has enabled 2fa will it ask him?? if settings has 2fa on it should force all users to enable 2fa? 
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

            var requestedDeviceId = GetOrCreateDeviceId(httpContext);
            var sessionAvailabilityError = await ValidateSessionAvailability(db, user.Id, requestedDeviceId, now);
            if (sessionAvailabilityError != null)
                return TypedResults.Ok(sessionAvailabilityError);

            bool isGlobal2FAEnabled = settings?.IsTwoFactorAuthEnabled ?? false;

            if (isGlobal2FAEnabled)
            {
                ClearLockout(user.UserSecurity);
                await db.SaveChangesAsync();
                var passwordProof = CompanyWebAccess.AppliesTo(httpContext)
                    ? CompanyWebAccess.IssuePasswordProof(httpContext, user, requestedDeviceId)
                    : null;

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

            var geoFenceEvaluation = await EvaluateGeoFenceAsync(db, geoFenceService, user, httpContext, now);
            if (geoFenceEvaluation.Error != null)
                return TypedResults.Ok(geoFenceEvaluation.Error);

            if (IsCompanySignIn(httpContext))
                return await FinishCompanySignInAsync(db, config, geoFenceService, geoFenceEvaluation, httpContext, user, requestedDeviceId);

            var loginResponse = await CreateSessionAndTokenResponse(db, config, geoFenceService, geoFenceEvaluation, httpContext, user, requestedDeviceId, now);
            return TypedResults.Ok(loginResponse);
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

            if (user == null || user.UserSecurity == null)
                return TypedResults.BadRequest("User not found or 2FA not enabled.");

            var requestedDeviceId = GetOrCreateDeviceId(httpContext);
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
                return TypedResults.Ok(sessionAvailabilityError);

            var geoFenceEvaluation = await EvaluateGeoFenceAsync(db, geoFenceService, user, httpContext, now);
            if (geoFenceEvaluation.Error != null)
                return TypedResults.Ok(geoFenceEvaluation.Error);

            if (IsCompanySignIn(httpContext))
                return await FinishCompanySignInAsync(db, config, geoFenceService, geoFenceEvaluation, httpContext, user,
                    requestedDeviceId, user.UserSecurity.TwoFactorSecretKey, enroll: true);

            // ✅ Enable 2FA for the user only after login policy checks pass.
            user.UserSecurity.IsTwoFactorEnabled = true;

            var response = await CreateSessionAndTokenResponse(db, config, geoFenceService, geoFenceEvaluation, httpContext, user, requestedDeviceId, now);
            return TypedResults.Ok(new
            {
                Message = "2FA setup successfully verified and enabled.",
                response.AccessToken,
                response.RefreshToken,
                response.KycToken,
                response.SessionId,
                response.DeviceId,
                response.SessionExpiresAt,
                response.HeartbeatIntervalMinutes,
                response.DebugClientIp
            });
        }

        /// <summary> Verify Google Authenticator 2FA </summary>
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

            if (user == null || user.UserSecurity?.IsTwoFactorEnabled != true)
                return TypedResults.BadRequest("2FA is not enabled for this user.");

            var requestedDeviceId = GetOrCreateDeviceId(httpContext);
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
                return TypedResults.Ok(sessionAvailabilityError);

            var geoFenceEvaluation = await EvaluateGeoFenceAsync(db, geoFenceService, user, httpContext, now);
            if (geoFenceEvaluation.Error != null)
                return TypedResults.Ok(geoFenceEvaluation.Error);

            if (IsCompanySignIn(httpContext))
                return await FinishCompanySignInAsync(db, config, geoFenceService, geoFenceEvaluation, httpContext, user,
                    requestedDeviceId, verifiedSecret);

            var response = await CreateSessionAndTokenResponse(db, config, geoFenceService, geoFenceEvaluation, httpContext, user, requestedDeviceId, now);

            // Re-enrollment can finish while a login using the old authenticator is in flight.
            var currentSecret = await db.UserSecurities.Where(security => security.UserId == user.Id)
                .Select(security => security.TwoFactorSecretKey).SingleOrDefaultAsync();
            if (!string.Equals(currentSecret, verifiedSecret, StringComparison.Ordinal))
            {
                var session = await db.UserSessions.SingleAsync(item => item.SessionId == response.SessionId);
                session.IsActive = false;
                session.RefreshToken = null;
                session.LoggedOutAt = DateTimeOffset.UtcNow;
                await db.SaveChangesAsync();
                return TypedResults.BadRequest("Your authenticator changed. Please sign in again.");
            }

            return TypedResults.Ok(new
            {
                Message = "2FA verification successful.",
                response.AccessToken,
                response.RefreshToken,
                response.KycToken,
                response.SessionId,
                response.DeviceId,
                response.SessionExpiresAt,
                response.HeartbeatIntervalMinutes,
                response.DebugClientIp
            });
        }


        private static IResult CompanyPasswordProofError() => TypedResults.Json(BuildAuthError(
            401, "AUTH_COMPANY_PROOF_REQUIRED", "Sign in again to verify your authenticator.",
            "سجّل الدخول مرة أخرى للتحقق من تطبيق المصادقة.", null), statusCode: 401);

        private static bool IsCompanySignIn(HttpContext context) =>
            CompanyWebAccess.AppliesTo(context) || MobileAuthEndpoints.IsCompanySignIn(context);

        private static async Task<IResult> FinishCompanySignInAsync(
            CompAuthApiDbContext db, IConfiguration config, IGeoFenceService geoFenceService,
            GeoFenceEvaluationDto geoFenceEvaluation, HttpContext context, User user, string deviceId,
            string? verifiedSecret = null, bool enroll = false)
        {
            var mobile = MobileAuthEndpoints.IsCompanySignIn(context);
            var decision = await CompanyWebAccess.ReadAsync(context, config, user);
            if (decision is null || (decision.Status == "approved" && decision.Profile is null))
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
                    if (mobile) return TypedResults.Ok(new { companyBlock = new { decision.Status, decision.Message } });
                    return TypedResults.Ok(new
                    {
                        CompanyAccess = decision, DeviceId = deviceId,
                        CompletionToken = CompanyWebAccess.IssueCompletionToken(config, user, decision)
                    });
                }

                var session = await CreateSessionAndTokenResponse(db, config, geoFenceService, geoFenceEvaluation,
                    context, current, deviceId, now);
                await transaction.CommitAsync(context.RequestAborted);
                if (mobile) return TypedResults.Ok(session);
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
                RefreshToken = refreshToken,
                IpAddress = GetClientIp(httpContext),
                UserAgent = TrimToLength(httpContext.Request.Headers.UserAgent.ToString(), 512),
                LastSeenAt = now,
                ExpiresAt = now.AddMinutes(AbsoluteSessionMinutes),
                IsActive = true,
                CreatedAt = now,
                UpdatedAt = now
            };

            db.UserSessions.Add(session);
            await geoFenceService.RecordLoginEventAsync(user, geoFenceEvaluation, now, true, session.SessionId);

            ClearLockout(user.UserSecurity);
            user.UserSecurity.LastLogin = now;
            user.UserSecurity.RefreshToken = refreshToken;
            user.UserSecurity.RefreshTokenExpiry = now.AddDays(7);

            var accessToken = GenerateJwtTokenForCompAuthApi(user, config, session.SessionId);
            var kycToken = GenerateJwtTokenForKycApi(user, config);

            await db.SaveChangesAsync();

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
                        activeUserId = activeDeviceSession.UserId,
                        activeSessionId = activeDeviceSession.SessionId,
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
                        activeSessionId = activeUserSession.SessionId,
                        activeDeviceId = activeUserSession.DeviceId,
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
            var rawDeviceId = httpContext.Request.Cookies[DeviceCookieName];
            return IsSafeToken(rawDeviceId) ? rawDeviceId! : Guid.NewGuid().ToString("N");
        }

        private static string? GetSessionId(HttpContext httpContext)
        {
            var sessionClaim = httpContext.User.FindFirst(SessionIdClaimType)?.Value;
            if (IsSafeToken(sessionClaim)) return sessionClaim;

            var cookieSession = httpContext.Request.Cookies[SessionCookieName];
            return IsSafeToken(cookieSession) ? cookieSession : null;
        }

        internal static bool IsSafeToken(string? value)
        {
            return !string.IsNullOrWhiteSpace(value) &&
                   value.Length <= 64 &&
                   value.All(c => char.IsLetterOrDigit(c) || c == '-' || c == '_');
        }

        private static string? GetClientIp(HttpContext httpContext)
        {
            var forwardedFor = httpContext.Request.Headers["X-Forwarded-For"].FirstOrDefault();
            var ip = !string.IsNullOrWhiteSpace(forwardedFor)
                ? forwardedFor.Split(',').FirstOrDefault()?.Trim()
                : httpContext.Connection.RemoteIpAddress?.ToString();

            return TrimToLength(ip, 64);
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

        private static string GenerateJwtTokenForCompAuthApi(User user, IConfiguration config, string sessionId)
        {
            var jwtSection = config.GetSection("Jwt");
            var keyString = jwtSection["Key"] ?? throw new InvalidOperationException("JWT Key is missing in configuration.");
            var key = Encoding.UTF8.GetBytes(keyString);
            var tokenHandler = new JwtSecurityTokenHandler();

            var claims = new[]
            {
                new Claim(ClaimTypes.NameIdentifier, user.Id.ToString()),
                new Claim(ClaimTypes.Email, user.Email),
                new Claim(ClaimTypes.Role, user.Role?.TitleLT ?? "Unassigned"),
                new Claim(ClaimTypes.GroupSid, user.BranchId ?? ""),
                new Claim(ClaimTypes.Sid, user.Id.ToString()),
                new Claim(SessionIdClaimType, sessionId)
            };

            var tokenDescriptor = new SecurityTokenDescriptor
            {
                Subject = new ClaimsIdentity(claims),
                Expires = DateTime.Now.AddMinutes(180),
                Issuer = jwtSection["Issuer"],
                Audience = jwtSection["Audience"],
                SigningCredentials = new SigningCredentials(new SymmetricSecurityKey(key), SecurityAlgorithms.HmacSha256Signature)
            };

            var token = tokenHandler.CreateToken(tokenDescriptor);
            return tokenHandler.WriteToken(token);
        }

        private static string GenerateJwtTokenForKycApi(User user, IConfiguration config)
        {
            var jwtSection = config.GetSection("Jwt");
            var keyString = jwtSection["Key"] ?? throw new InvalidOperationException("JWT Key is missing in configuration.");
            var key = Encoding.UTF8.GetBytes(keyString);
            var tokenHandler = new JwtSecurityTokenHandler();

            // KYC-specific claims (matching the structure you need)
            var claims = new[]
                {
                    new Claim("http://schemas.xmlsoap.org/ws/2005/05/identity/claims/nameidentifier", "ismat.ayash@gmail.com"),
                    new Claim("http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress", "ismat.ayash@gmail.com"),
                    new Claim("http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name", "arabic´"),  // FullNameAR
                    new Claim("http://schemas.xmlsoap.org/ws/2005/05/identity/claims/givenname", "Ismat Ayash Staging"),  // FullNameLT
                    new Claim("http://schemas.xmlsoap.org/ws/2005/05/identity/claims/uri", ""),
                    new Claim("http://schemas.microsoft.com/ws/2008/06/identity/claims/role", "SuperAdmin"),
                    new Claim("http://schemas.microsoft.com/ws/2008/06/identity/claims/groupsid", "0011"),
                    new Claim("http://schemas.xmlsoap.org/ws/2005/05/identity/claims/sid", "4"),
                    new Claim("nbf", "1742372867"),  // Example NBF timestamp (Unix time)
                    new Claim("exp", "1742977667"),  // Example EXP timestamp (Unix time)
                    new Claim("iss", "http://localhost:5000/"),
                    new Claim("aud", "http://localhost:5000/")
                };


            var tokenDescriptor = new SecurityTokenDescriptor
            {
                Subject = new ClaimsIdentity(claims),
                Expires = DateTime.Now.AddHours(1),
                Issuer = jwtSection["Issuer"],
                Audience = jwtSection["Audience"],
                SigningCredentials = new SigningCredentials(new SymmetricSecurityKey(key), SecurityAlgorithms.HmacSha256Signature)
            };

            var token = tokenHandler.CreateToken(tokenDescriptor);
            return tokenHandler.WriteToken(token);
        }

        public static async Task<IResult> RefreshToken(
            CompAuthApiDbContext db,
            IConfiguration config,
            [FromBody] RefreshTokenRequestDto dto)
        {
            if (dto is null || string.IsNullOrWhiteSpace(dto.RefreshToken))
                return TypedResults.BadRequest("Refresh token is missing.");

            return await db.Database.CreateExecutionStrategy().ExecuteAsync(async Task<IResult> () =>
            {
                await using var transaction = await db.Database.BeginTransactionAsync(System.Data.IsolationLevel.Serializable);
                var now = DateTimeOffset.UtcNow;
                var session = await db.UserSessions.AsNoTracking()
                    .Include(s => s.User).ThenInclude(u => u!.Role)
                    .Include(s => s.User).ThenInclude(u => u!.UserSecurity)
                    .FirstOrDefaultAsync(s => s.RefreshToken == dto.RefreshToken && s.IsActive && s.ExpiresAt > now);

                if (session?.User?.UserSecurity == null || !IsSessionActive(session, now))
                    return TypedResults.Unauthorized();

                var accessToken = GenerateJwtTokenForCompAuthApi(session.User, config, session.SessionId);
                var refreshToken = GenerateRefreshToken();
                await db.UserSessions.Where(s => s.Id == session.Id).ExecuteUpdateAsync(s => s
                    .SetProperty(row => row.RefreshToken, refreshToken)
                    .SetProperty(row => row.LastSeenAt, now));
                await db.UserSecurities.Where(u => u.UserId == session.UserId).ExecuteUpdateAsync(s => s
                    .SetProperty(row => row.RefreshToken, refreshToken)
                    .SetProperty(row => row.RefreshTokenExpiry, now.AddDays(7)));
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
