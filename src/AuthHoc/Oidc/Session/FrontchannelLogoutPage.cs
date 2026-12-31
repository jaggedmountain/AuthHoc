using System.Text;
using System.Text.Encodings.Web;
using Microsoft.AspNetCore.Http;

namespace AuthHoc.Oidc.Session;

/// <summary>
/// The page a browser sign-out passes through when clients asked for front-channel logout (§3): each client's URI in
/// a hidden iframe, then on to <c>continueTo</c> once they have all loaded, or after a few seconds regardless — one
/// slow client must not strand the user here. Without script, a meta refresh does the same.
/// </summary>
public static class FrontchannelLogoutPage
{
    public const int WaitSeconds = 3;

    public static IResult Result(IReadOnlyList<string> frontchannelUris, string continueTo)
    {
        var html = HtmlEncoder.Default;
        var target = html.Encode(continueTo);
        var page = new StringBuilder()
            .Append("<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>Signing out…</title>")
            .Append($"<meta http-equiv=\"refresh\" content=\"{WaitSeconds + 2};url={target}\">")
            .Append("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">")
            .Append("<style>body{font:16px system-ui,sans-serif;display:grid;place-items:center;min-height:90vh;color:#555}</style>")
            // The target goes in a data attribute and every URI in an attribute, encoded: nothing caller-influenced is script.
            .Append($"</head><body data-continue=\"{target}\"><p>Signing out…</p>");

        foreach (var uri in frontchannelUris)
            page.Append($"<iframe src=\"{html.Encode(uri)}\" hidden title=\"Signing out\"></iframe>");

        page.Append("<script>(() => {")
            .Append("const go = () => location.replace(document.body.dataset.continue);")
            .Append("const frames = [...document.querySelectorAll('iframe')]; let left = frames.length;")
            .Append("frames.forEach(f => f.addEventListener('load', () => { if (--left === 0) go(); }));")
            .Append($"setTimeout(go, {WaitSeconds * 1000});")
            .Append("})();</script></body></html>");

        return Results.Content(page.ToString(), "text/html; charset=utf-8");
    }
}
