using EFD.Server;

namespace EFD.Tests;

public sealed class SecurityTests
{
    [Fact]
    public void PasswordHashVerifyRoundTrips()
    {
        string password = "A-long-test-password!42";
        string hash = Security.HashPassword(password);

        Assert.True(Security.VerifyPassword(password, hash));
        Assert.False(Security.VerifyPassword(password + "wrong", hash));
    }

    [Fact]
    public void PasswordsWithDifferentLengthsAreRejected()
    {
        Assert.Equal("Use at least 12 characters.", Security.PasswordProblem("short"));
        Assert.Null(Security.PasswordProblem("a-long-enough-password"));
    }

    [Fact]
    public void FixedEqualsUsesConstantLengthComparison()
    {
        Assert.True(Security.FixedEquals("same", "same"));
        Assert.False(Security.FixedEquals("same", "different"));
        Assert.False(Security.FixedEquals(null, "value"));
    }
}
