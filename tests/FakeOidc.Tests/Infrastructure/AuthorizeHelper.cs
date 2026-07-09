using System.Net;
using Microsoft.AspNetCore.WebUtilities;

namespace FakeOidc.Tests.Infrastructure;

public static class AuthorizeHelper
{
    // Calls /authorize expecting a successful 302 redirect back to the client, and
    // returns the target Location so the caller can pull `code`/`state`/`error` off it.
    public static async Task<Uri> AuthorizeAsync(HttpClient client, IDictionary<string, string?> queryParams)
    {
        var response = await client.GetAsync(QueryHelpers.AddQueryString("/authorize", queryParams));

        if (response.StatusCode != HttpStatusCode.Found)
        {
            throw new InvalidOperationException(
                $"Expected 302 from /authorize but got {(int)response.StatusCode}: {await response.Content.ReadAsStringAsync()}");
        }

        return response.Headers.Location ?? throw new InvalidOperationException("302 response had no Location header.");
    }

    public static string? GetQueryParam(Uri uri, string name) =>
        QueryHelpers.ParseQuery(uri.Query).TryGetValue(name, out var values) ? values.ToString() : null;
}
