namespace Identity.Infraestrutura.Test.TestHelpers;

internal sealed class FakeTimeProvider : TimeProvider
{
    private DateTimeOffset _utcNow;
    private readonly TimeZoneInfo _localTimeZone;

    public FakeTimeProvider(DateTimeOffset utcNow, TimeZoneInfo? localTimeZone = null)
    {
        _utcNow = utcNow;
        _localTimeZone = localTimeZone ?? TimeZoneInfo.Utc;
    }

    public override DateTimeOffset GetUtcNow() => _utcNow;

    public override TimeZoneInfo LocalTimeZone => _localTimeZone;

    public void SetUtcNow(DateTimeOffset utcNow) => _utcNow = utcNow;
}
