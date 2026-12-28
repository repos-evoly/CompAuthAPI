using System;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using CompAuthApi.Data.Context;
using CompAuthApi.Core.Dtos;
using CompAuthApi.Validators;
using FluentValidation;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Http.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.IdentityModel.Tokens;
using Microsoft.OpenApi.Models;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Configuration;
using CompAuthApi.Core.Filters;
using CompAuthApi.Core.Repositories;
using CompAuthApi.Core.Services;
using Microsoft.AspNetCore.Builder;
using CompAuthApi.Core.Abstractions;
using Microsoft.Extensions.Hosting;
using CompAuthApi.Data.Seeding;
using CompAuthApi.Data.Repositories;
using CompAuthApi.Core.Authentication;
using CompAuthApi.Core.Devices;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.RateLimiting;
using System.Threading.RateLimiting;

namespace CompAuthApi.Core.Startup
{
  public static class DependencyInjectionSetup
  {
    public static WebApplicationBuilder RegisterServices(this WebApplicationBuilder builder)
    {
      var issuer = builder.Configuration["Jwt:Issuer"] ?? throw new ArgumentNullException("Jwt:Issuer is missing in configuration.");
      var audience = builder.Configuration["Jwt:Audience"] ?? throw new ArgumentNullException("Jwt:Audience is missing in configuration.");
      var jwtKey = builder.Configuration["Jwt:PrivateKeyPem"] ?? throw new ArgumentNullException("Jwt:PrivateKeyPem is missing in configuration.");

      builder.Services.RegisterCors();
      builder.Services.RegisterSwagger();
      _ = AccessKeys.Signer(builder.Configuration);
      AccessKeys.Signer(builder.Configuration);
      builder.Services.RegisterAuths(issuer, audience, jwtKey);
      builder.Services.RegisterMobileServiceAuthentication(builder.Configuration);
      builder.Services.RegisterMobileAuthRateLimits();
      builder.Services
        .AddOptions<DeviceSecurityOptions>()
        .Bind(builder.Configuration.GetSection(DeviceSecurityOptions.SectionName));
      builder.Services.AddScoped<IDeviceSecurityService, DeviceSecurityService>();
      var recoveryProtection = builder.Services.AddDataProtection().SetApplicationName("CompAuthApi");
      var recoveryKeysPath = builder.Configuration["AuthenticatorReenrollment:DataProtectionKeysPath"];
      if (!string.IsNullOrWhiteSpace(recoveryKeysPath))
        recoveryProtection.PersistKeysToFileSystem(new DirectoryInfo(recoveryKeysPath));
      builder.Services.AddHttpClient("AuthenticatorReenrollmentBank", client => client.Timeout = TimeSpan.FromSeconds(8))
        .ConfigurePrimaryHttpMessageHandler(() => new HttpClientHandler { AllowAutoRedirect = false });
      builder.Services.AddHttpClient("CompanyWebAccess", client => client.Timeout = TimeSpan.FromSeconds(8))
        .ConfigurePrimaryHttpMessageHandler(() => new HttpClientHandler { AllowAutoRedirect = false });
      builder.Services.AddHttpContextAccessor();
      builder.Services.AddScoped<IDeviceAdministrationService, DeviceAdministrationService>();
      builder.Services.AddScoped<IDeviceAttestationValidator, DeviceAttestationValidator>();
      builder.Services.AddScoped<IMobilePushTokenService, MobilePushTokenService>();
      if (builder.Environment.IsDevelopment())
      {
        builder.Services.AddDbContext<CompAuthApiDbContext>(opt =>
            opt.UseSqlServer(
              builder.Configuration["ConnectionStrings:DevConnection"],
              x => x.EnableRetryOnFailure(maxRetryCount: 5, maxRetryDelay: TimeSpan.FromSeconds(10), errorNumbersToAdd: null)
            ));
      }
      else if (builder.Environment.IsStaging())
      {
        builder.Services.AddDbContext<CompAuthApiDbContext>(opt =>
            opt.UseSqlServer(
              builder.Configuration["ConnectionStrings:StagingConnection"],
              x => x.EnableRetryOnFailure(maxRetryCount: 5, maxRetryDelay: TimeSpan.FromSeconds(10), errorNumbersToAdd: null)
            ));
      }
      else
      {
        builder.Services.AddDbContext<CompAuthApiDbContext>(opt =>
            opt.UseSqlServer(
              builder.Configuration["ConnectionStrings:ProdConnection"],
              x => x.EnableRetryOnFailure(maxRetryCount: 5, maxRetryDelay: TimeSpan.FromSeconds(10), errorNumbersToAdd: null)
            ));
      }
      builder.Services.AddHttpContextAccessor();
      builder.Services.AddTransient<DataSeeder>();
      builder.Services.AddAutoMapper(typeof(MappingConfig));
      builder.Services.Configure<JsonOptions>(options =>
      {
        options.SerializerOptions.PropertyNamingPolicy = JsonNamingPolicy.CamelCase;
        options.SerializerOptions.WriteIndented = true;
        options.SerializerOptions.ReferenceHandler = ReferenceHandler.IgnoreCycles;
        options.SerializerOptions.Converters.Add(new JsonStringEnumConverter(JsonNamingPolicy.CamelCase));
      });

      builder.Services.RegisterValidators();
      builder.Services.RegisterRepos();
      return builder;
    }

    public static IServiceCollection RegisterCors(this IServiceCollection cors)
    {
      cors.AddCors(options =>
            {
              options.AddPolicy("AllowSpecificOrigins",
                    builder =>
                    {
                      builder.WithOrigins("http://localhost",
                                          "http://10.3.3.11",
                                          "http://localhost:3000",
                                          "http://localhost:3012",
                                          "http://10.3.3.11:3012",
                                          "http://10.3.3.11:3013",
                                          "http://localhost:3012",
                                          "http://10.3.3.11:3012",
                                          "http://localhost:5000",
                                          "http://10.1.1.205",
                                          "http://10.1.1.205:3012",
                                          "http://192.168.0.245:3012",
                                          "http://192.168.0.245:3013",
                                          "http://192.168.113.10",
                                          "http://192.168.113.10:3012",
                                          "http://192.168.113.11",
                                          "http://192.168.113.11:3012",
                                          "http://10.1.1.205:3012",
                                          "http://10.1.1.205:3013",
                                          "http://localhost:3013",
                                          "https://webanking.bcd.ly/Companygw",
                                          "http://10.1.1.205:3013")
                             .AllowAnyHeader()
                             .AllowAnyMethod()
                             .AllowCredentials();
                    });
            });
      return cors;
    }

    public static IServiceCollection RegisterAuths(this IServiceCollection auth, string issuer, string audience, string jwtKey)
    {
      auth.AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
      .AddJwtBearer(options =>
            {
              options.RequireHttpsMetadata = false;
              options.SaveToken = true;
              options.TokenValidationParameters = new TokenValidationParameters()
              {
                ValidateActor = true,
                ValidateAudience = true,
                ValidateLifetime = true,
                ValidateIssuer = true,
                ClockSkew = TimeSpan.Zero,
                ValidAlgorithms = new[] { SecurityAlgorithms.RsaSha256 },
                ValidTypes = new[] { "at+jwt" },
                ValidateIssuerSigningKey = true,
                ValidIssuer = issuer,
                ValidAudience = audience,
                IssuerSigningKey = AccessKeys.Read(jwtKey)
              };
              options.Events = new JwtBearerEvents
              {
                OnMessageReceived = context =>
                {
                  // The refresh endpoint verifies even expired tokens and consumes its own proof.
                  if (context.Request.Path.StartsWithSegments("/api/auth/refresh-token"))
                    context.NoResult();
                  return Task.CompletedTask;
                },
                OnTokenValidated = async context =>
                {
                  var http = context.HttpContext;
                  var principal = context.Principal!;
                  var id = principal.FindFirst("sessionId")?.Value;
                  if (!Guid.TryParseExact(id, "N", out _) ||
                      !int.TryParse(principal.FindFirst(System.Security.Claims.ClaimTypes.NameIdentifier)?.Value, out var userId) ||
                      !Guid.TryParseExact(principal.FindFirst("jti")?.Value, "N", out _) ||
                      !principal.HasClaim("token_use","access") || !principal.HasClaim("mfa","totp"))
                  {
                    context.Fail("Missing authentication evidence.");
                    return;
                  }
                  var db = http.RequestServices.GetRequiredService<CompAuthApiDbContext>();
                  var now = DateTimeOffset.UtcNow;
                  var session = await db.UserSessions.AsNoTracking().Include(s => s.User).ThenInclude(u => u!.Role)
                      .Include(s => s.User).ThenInclude(u => u!.UserSecurity)
                      .SingleOrDefaultAsync(s => s.SessionId == id && s.UserId == userId, http.RequestAborted);
                  http.Items["SecurityUser"] = userId;
                  http.Items["SecuritySession"] = AccessKeys.Digest(id!);
                  if (session?.ClientType == "web" &&
                      (string.IsNullOrEmpty(session.BrowserKeyHash) || !principal.HasClaim("browser_key", session.BrowserKeyHash) ||
                       !await BrowserProofStore.ConsumeAsync(http, session.BrowserKeyHash)))
                  {
                    context.Fail("Browser proof required.");
                    return;
                  }
                  var logout = http.GetEndpoint()?.Metadata.GetMetadata<SessionLogout>() is not null;
                  if (session?.MfaVerifiedAt is null || session.User?.Active != true ||
                      !principal.HasClaim("device_ref", AccessKeys.Digest(session.DeviceId)) ||
                      session.ClientType != principal.FindFirst("client_type")?.Value ||
                      !principal.HasClaim("auth_time",session.MfaVerifiedAt.Value.ToUnixTimeSeconds().ToString()) ||
                      !principal.HasClaim(System.Security.Claims.ClaimTypes.Role,session.User.Role?.TitleLT ?? "Unassigned") ||
                      !logout && (session.User.UserSecurity?.IsTwoFactorEnabled != true || !session.IsActive || session.LoggedOutAt != null || session.RevokedAt != null ||
                      session.ExpiresAt <= now || session.LastSeenAt <= now.AddMinutes(-5)))
                  {
                    http.Items["SecurityEvent"] = "SESSION_REJECTED";
                    context.Fail("Authentication session is expired or inactive.");
                    return;
                  }
                },
              };
            });
      // Define the set or roles in policies
      auth.AddAuthorization(a =>
      {
        a.AddPolicy("AdminSession", p => p.AddAuthenticationSchemes(JwtBearerDefaults.AuthenticationScheme)
            .RequireAuthenticatedUser().RequireClaim("client_type", "admin"));
        a.AddPolicy("requireAuthUser", b => b
              .AddAuthenticationSchemes(JwtBearerDefaults.AuthenticationScheme)
              .RequireAuthenticatedUser());
        a.AddPolicy("AdmMak", b => b.RequireClaim("client_type", "admin").RequireRole("SuperAdmin", "Admin", "Maker"));
        a.AddPolicy("AdmChk", b => b.RequireClaim("client_type", "admin").RequireRole("SuperAdmin", "Admin", "Checker", "GeneralChecker"));
        a.AddPolicy("AdmMakChk", b => b.RequireClaim("client_type", "admin").RequireRole("SuperAdmin", "Admin", "Maker", "Checker", "GeneralChecker"));
        a.AddPolicy("AdmViwChk", b => b.RequireClaim("client_type", "admin").RequireRole("SuperAdmin", "Admin", "Viewer", "Checker", "GeneralChecker"));
      });
      return auth;
    }

    public static IServiceCollection RegisterMobileServiceAuthentication(
      this IServiceCollection services,
      IConfiguration configuration)
    {
      services
        .AddOptions<ServiceTokenOptions>()
        .Bind(configuration.GetSection(ServiceTokenOptions.SectionName));
      services.AddSingleton(TimeProvider.System);
      services.AddSingleton<ServiceTokenService>();
      services.AddSingleton<IServiceTokenService>(provider =>
        provider.GetRequiredService<ServiceTokenService>());
      services.AddSingleton<IMobileAuthChallengeService>(provider =>
        provider.GetRequiredService<ServiceTokenService>());

      services.AddAuthentication()
        .AddScheme<AuthenticationSchemeOptions, ServiceTokenAuthenticationHandler>(
          ServiceAuthenticationDefaults.Scheme,
          _ => { });

      services.AddAuthorization(options =>
      {
        options.AddPolicy(
          ServiceAuthenticationDefaults.RequireMobileBffServicePolicy,
          policy => policy
            .AddAuthenticationSchemes(ServiceAuthenticationDefaults.Scheme)
            .RequireAuthenticatedUser()
            .RequireClaim(
              "token_type",
              ServiceAuthenticationDefaults.ServiceTokenType));

        options.AddPolicy(
          ServiceAuthenticationDefaults.RequireCompanyUserAndMobileBffServicePolicy,
          policy => policy
            .AddAuthenticationSchemes(
              JwtBearerDefaults.AuthenticationScheme,
              ServiceAuthenticationDefaults.Scheme)
            .RequireAssertion(context =>
              context.User.HasClaim(
                "token_type",
                ServiceAuthenticationDefaults.ServiceTokenType) &&
              context.User.HasClaim(claim =>
                claim.Type == "sessionId" &&
                !string.IsNullOrWhiteSpace(claim.Value)) &&
              context.User.HasClaim(claim =>
                claim.Type == System.Security.Claims.ClaimTypes.NameIdentifier &&
                !string.IsNullOrWhiteSpace(claim.Value))));
      });

      return services;
    }

    public static IServiceCollection RegisterMobileAuthRateLimits(
      this IServiceCollection services)
    {
      services.AddRateLimiter(options =>
      {
        options.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
        options.AddFixedWindowLimiter("service-auth-token", limiter =>
        {
          limiter.PermitLimit = 10;
          limiter.Window = TimeSpan.FromMinutes(1);
          limiter.QueueLimit = 0;
          limiter.AutoReplenishment = true;
        });
        options.AddFixedWindowLimiter("mobile-auth-sensitive", limiter =>
        {
          limiter.PermitLimit = 60;
          limiter.Window = TimeSpan.FromMinutes(1);
          limiter.QueueLimit = 0;
          limiter.AutoReplenishment = true;
        });
        options.AddFixedWindowLimiter("mobile-auth-standard", limiter =>
        {
          limiter.PermitLimit = 240;
          limiter.Window = TimeSpan.FromMinutes(1);
          limiter.QueueLimit = 0;
          limiter.AutoReplenishment = true;
        });
        options.AddFixedWindowLimiter("web-authenticator-recovery", limiter =>
        {
          limiter.PermitLimit = 240;
          limiter.Window = TimeSpan.FromMinutes(1);
          limiter.QueueLimit = 0;
          limiter.AutoReplenishment = true;
        });
      });

      return services;
    }

    public static IServiceCollection RegisterValidators(this IServiceCollection validators)
    {
      return validators;
    }

    public static IServiceCollection RegisterRepos(this IServiceCollection services)
    {
      services.AddEndpointsApiExplorer();
      services.AddScoped(typeof(IRepository<>), typeof(Repository<>));
      services.AddScoped<IQrCodeRepository, QrCodeRepository>();

      services.AddScoped<IGeoFenceService, GeoFenceService>();
      services.AddTransient<IUnitOfWork, UnitOfWork>();

      return services;
    }


    public static IServiceCollection RegisterSwagger(this IServiceCollection services)
    {
      services.AddSwaggerGen(options =>
          {
            options.AddSecurityDefinition("Bearer", new OpenApiSecurityScheme
            {
              Scheme = "Bearer",
              BearerFormat = "JWT",
              In = ParameterLocation.Header,
              Name = "Authorization",
              Description = "Bearer Authentication with JWT Token",
              Type = SecuritySchemeType.Http
            });
            options.AddSecurityRequirement(new OpenApiSecurityRequirement
            {
              {
                new OpenApiSecurityScheme
                {
                  Reference = new OpenApiReference
                  {
                    Id = "Bearer",
                    Type = ReferenceType.SecurityScheme
                  }
                },
                new List<string>()
              }
            });
            options.OperationFilter<FileUploadOperationFilter>();
          });

      return services;
    }
  }
}
