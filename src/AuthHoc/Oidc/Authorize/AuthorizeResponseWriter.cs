using System.Text;
using System.Text.Encodings.Web;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.WebUtilities;

namespace AuthHoc.Oidc.Authorize;

/// <summary>Delivers authorization responses to the client's redirect_uri: <c>query</c> (default) or <c>form_post</c>.</summary>
public static class AuthorizeResponseWriter
{
    public const string FormPost = "form_post";

    public static IResult Code(string redirectUri, string? responseMode, string code, string? state, string issuer) =>
        Write(redirectUri, responseMode, [("code", code), ("state", state), ("iss", issuer)]);

    public static IResult Error(string redirectUri, string? responseMode, string error, string? description, string? state, string issuer) =>
        Write(redirectUri, responseMode, [("error", error), ("error_description", description), ("state", state), ("iss", issuer)]);

    public static IResult Write(string redirectUri, string? responseMode, IEnumerable<(string Name, string? Value)> parameters)
    {
        var present = parameters.Where(p => p.Value is not null).Select(p => (p.Name, Value: p.Value!)).ToArray();

        if (responseMode == FormPost)
            return Results.Content(FormPostDocument(redirectUri, present), "text/html; charset=utf-8");

        var url = QueryHelpers.AddQueryString(redirectUri, present.Select(p => new KeyValuePair<string, string?>(p.Name, p.Value)));
        return Results.Redirect(url);
    }

    private static string FormPostDocument(string action, IEnumerable<(string Name, string Value)> parameters)
    {
        var html = HtmlEncoder.Default;
        var sb = new StringBuilder();
        sb.Append("<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>Continue</title></head>");
        sb.Append("<body onload=\"document.forms[0].submit()\">");
        sb.Append("<form method=\"post\" action=\"").Append(html.Encode(action)).Append("\">");
        foreach (var (name, value) in parameters)
        {
            sb.Append("<input type=\"hidden\" name=\"").Append(html.Encode(name))
              .Append("\" value=\"").Append(html.Encode(value)).Append("\">");
        }
        sb.Append("<noscript><button type=\"submit\">Continue</button></noscript>");
        sb.Append("</form></body></html>");
        return sb.ToString();
    }
}
