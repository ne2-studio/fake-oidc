using System.Net;
using Microsoft.AspNetCore.WebUtilities;

namespace FakeOidc.Tests.Infrastructure;

public static class AuthorizeHelper
{
    // Calls /authorize expecting the identity-selection login screen (200 HTML) and
    // returns its body so callers can assert on which users are listed.
    public static async Task<string> GetLoginPageAsync(HttpClient client, IDictionary<string, string?> queryParams)
    {
        var response = await client.GetAsync(QueryHelpers.AddQueryString("/authorize", queryParams));

        if (response.StatusCode != HttpStatusCode.OK)
        {
            throw new InvalidOperationException(
                $"Expected 200 from /authorize but got {(int)response.StatusCode}: {await response.Content.ReadAsStringAsync()}");
        }

        return await response.Content.ReadAsStringAsync();
    }

    // Simulates clicking a user on the login screen: calls /authorize/select with the
    // original authorize params plus the chosen user, expecting a 302 back to the client.
    public static async Task<Uri> SelectUserAsync(HttpClient client, IDictionary<string, string?> queryParams, string userKey)
    {
        var withUser = new Dictionary<string, string?>(queryParams) { ["user"] = userKey };
        var response = await client.GetAsync(QueryHelpers.AddQueryString("/authorize/select", withUser));

        if (response.StatusCode != HttpStatusCode.Found)
        {
            throw new InvalidOperationException(
                $"Expected 302 from /authorize/select but got {(int)response.StatusCode}: {await response.Content.ReadAsStringAsync()}");
        }

        return response.Headers.Location ?? throw new InvalidOperationException("302 response had no Location header.");
    }

    public static string? GetQueryParam(Uri uri, string name) =>
        QueryHelpers.ParseQuery(uri.Query).TryGetValue(name, out var values) ? values.ToString() : null;
}
