namespace CompAuthApi.Core.Dtos
{
    public class RefreshTokenRequestDto
    {
        public string? DeviceSessionBinding { get; set; }
        public string RefreshToken { get; set; } = "";
    }
}