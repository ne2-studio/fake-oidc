using System.Collections.Concurrent;
using FakeOidc.Models;

namespace FakeOidc.Services;

// In-memory, single-use store for authorization codes issued by /authorize.
public class AuthorizationCodeStore
{
    private readonly ConcurrentDictionary<string, AuthorizationCodeEntry> _codes = new();

    public void Add(AuthorizationCodeEntry entry) => _codes[entry.Code] = entry;

    // Peek without consuming, so a failed grant (e.g. bad PKCE verifier) doesn't burn the code.
    public bool TryGet(string code, out AuthorizationCodeEntry? entry)
    {
        if (_codes.TryGetValue(code, out entry) && entry.ExpiresAt > DateTimeOffset.UtcNow)
        {
            return true;
        }

        entry = null;
        return false;
    }

    // Codes are single-use: call once a grant has fully passed validation.
    public void Consume(string code) => _codes.TryRemove(code, out _);
}
