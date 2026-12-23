// WebAuthn needs script; this is all of it. No dependencies.
//
// The browser hands us ArrayBuffers and expects ArrayBuffers, while the server speaks base64url over JSON,
// so each ceremony is: decode the options, call the credentials API, re-encode the result, post it back.
(() => {
    "use strict";

    const fromBase64Url = (value) => {
        const padded = value.replace(/-/g, "+").replace(/_/g, "/");
        const binary = atob(padded + "=".repeat((4 - (padded.length % 4)) % 4));
        return Uint8Array.from(binary, (c) => c.charCodeAt(0));
    };

    const toBase64Url = (buffer) =>
        btoa(String.fromCharCode(...new Uint8Array(buffer)))
            .replace(/\+/g, "-")
            .replace(/\//g, "_")
            .replace(/=+$/, "");

    const antiforgery = () =>
        document.querySelector('input[name="__RequestVerificationToken"]')?.value ?? "";

    const postJson = (url, body) =>
        fetch(url, {
            method: "POST",
            headers: {
                "Content-Type": "application/json",
                "RequestVerificationToken": antiforgery(),
            },
            body: JSON.stringify(body),
        });

    const supported = () =>
        typeof window.PublicKeyCredential !== "undefined" && !!navigator.credentials;

    /**
     * Registration: navigator.credentials.create().
     * `request.options`, when given, is POSTed as JSON to get the options (a new account sends its username there);
     * `request.verify` adds fields to the verify body. A refused options request is returned as-is, like a refused
     * verify, so the caller reads `{ error }` from whichever response is not ok.
     */
    async function register(optionsUrl, verifyUrl, label, request) {
        const optionsResponse = request?.options
            ? await postJson(optionsUrl, request.options)
            : await fetch(optionsUrl);
        if (!optionsResponse.ok) return optionsResponse;

        const options = await optionsResponse.json();
        options.challenge = fromBase64Url(options.challenge);
        options.user.id = fromBase64Url(options.user.id);
        for (const credential of options.excludeCredentials ?? []) {
            credential.id = fromBase64Url(credential.id);
        }

        const created = await navigator.credentials.create({ publicKey: options });
        if (!created) throw new Error("No credential was created.");

        return postJson(verifyUrl, {
            ...(request?.verify ?? {}),
            label,
            response: {
                id: created.id,
                rawId: toBase64Url(created.rawId),
                transports: created.response.getTransports?.() ?? [],
                response: {
                    clientDataJSON: toBase64Url(created.response.clientDataJSON),
                    attestationObject: toBase64Url(created.response.attestationObject),
                },
            },
        });
    }

    /** Sign-in: navigator.credentials.get() with no credential list — the passkey names its own account. */
    async function authenticate(optionsUrl, verifyUrl, returnUrl) {
        const options = await (await fetch(optionsUrl)).json();
        options.challenge = fromBase64Url(options.challenge);

        const assertion = await navigator.credentials.get({ publicKey: options });
        if (!assertion) throw new Error("No assertion was produced.");

        return postJson(verifyUrl, {
            returnUrl,
            response: {
                id: assertion.id,
                rawId: toBase64Url(assertion.rawId),
                response: {
                    clientDataJSON: toBase64Url(assertion.response.clientDataJSON),
                    authenticatorData: toBase64Url(assertion.response.authenticatorData),
                    signature: toBase64Url(assertion.response.signature),
                    userHandle: assertion.response.userHandle ? toBase64Url(assertion.response.userHandle) : null,
                },
            },
        });
    }

    window.authhocPasskey = { supported, register, authenticate, toBase64Url, fromBase64Url };
})();
