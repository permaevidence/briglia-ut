// Email/calendar provider logic for the Name & email page (IdentityPage)
// and the Settings summary row. Pure functions, no i18n: QML maps the
// returned kinds to text. Exercised under node by
// scripts/email_provider_selftest.py (the same file the pages import).
//
// Owner decision 2026-10-24: Google email via gws was removed from Briglia
// (CLI setup-api refuses provider "gws"). The app offers only "none" and
// "agentmail" and never sends a gws_* key. An older CLI may still REPORT
// "gws" in its status; that, or any value this app does not know, is shown
// as guidance and never crashes the page.
//
// The app never sends remove_credentials (Codex 2026-10-24, plan v2): on
// every older CLI that flag deletes ~/.config/gws whatever the current
// provider is, and Briglia must never touch gws (owner decision D1). The
// request builder therefore has no deletion input at all.

var PROVIDER_IDS = ["none", "agentmail"];

// A copy, so a caller cannot change what is offered.
function providerIds() {
    return PROVIDER_IDS.slice();
}

// Selector index for the provider the CLI reports. Unknown or retired
// values select None (index 0); nothing is saved until the user taps Save.
function selectedIndexFor(current) {
    var i = typeof current === "string" ? PROVIDER_IDS.indexOf(current) : -1;
    return i >= 0 ? i : 0;
}

// "none" | "agentmail" | "removed_gws" | "unsupported"
function currentKind(current) {
    if (current === undefined || current === null || current === "" || current === "none")
        return "none";
    if (current === "agentmail")
        return "agentmail";
    if (typeof current === "string" && current.toLowerCase() === "gws")
        return "removed_gws";
    return "unsupported";
}

// The setup-api `email_calendar` section: {provider: "agentmail",
// install_cli: true[, api_key]} or {provider: "none"}. Any id this app does
// not offer becomes "none". Extra arguments are ignored on purpose.
function buildSection(selectedId, agentmailKey) {
    if (selectedId === "agentmail") {
        var section = {provider: "agentmail", install_cli: true};
        var key = typeof agentmailKey === "string" ? agentmailKey.trim() : "";
        if (key !== "") section.api_key = key;
        return section;
    }
    return {provider: "none"};
}
