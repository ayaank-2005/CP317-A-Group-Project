// Scam alerts page (#alerts, UI-5-T1): alert settings, the alert list, and the unread badge in the nav.
// Gets the signed-in user from auth.js (ScamShieldAuth and its "authchange" event).
// Load after ui.js and auth.js.

(function () {
    const { el, renderRedacted } = window.ScamShieldUI;

    const ALERT_CONFIG = {
        API_BASE: "",
        PAGE_SIZE: 10,
        TIMEOUT: 15000,
        POLL_MS: 120000,        // badge refresh interval
        MAX_KEYWORDS: 10,       // overwritten by the server's limits
        MIN_KEYWORD: 2,
        MAX_KEYWORD: 40
    };

    const SENDER_LABELS = { phone: "Phone", domain: "Website", email: "Email" };
    const LINK_PATTERN = /^#database\?report=[0-9a-f-]{36}$/i;

    const state = {
        authKnown: false,       // set once auth.js has reported
        user: null,
        rendered: false,
        categories: [],
        settings: null,         // last saved settings
        draft: null,            // unsaved form state
        limits: { maxKeywords: ALERT_CONFIG.MAX_KEYWORDS, minKeywordLength: ALERT_CONFIG.MIN_KEYWORD, maxKeywordLength: ALERT_CONFIG.MAX_KEYWORD },
        filter: "all",          // "all" | "unread"
        page: 1,
        unread: 0,
        saving: false,
        timer: null
    };

    const ui = {};

    // Unlike ScamShieldUI.api this never throws: it always resolves to { ok, status, body }, even on network errors
    async function api(path, options = {}) {
        const controller = new AbortController();
        const timer = setTimeout(() => controller.abort(), ALERT_CONFIG.TIMEOUT);

        try {
            const response = await fetch(`${ALERT_CONFIG.API_BASE}${path}`, {
                credentials: "same-origin",
                signal: controller.signal,
                ...options,
                headers: { Accept: "application/json", ...(options.body ? { "Content-Type": "application/json" } : {}) }
            });

            let body = null;
            try { body = await response.json(); } catch { /* no JSON in the reply */ }

            return { ok: response.ok, status: response.status, body };
        } catch (error) {
            const message = error.name === "AbortError"
                ? "That took too long. Please check your connection and try again."
                : "We couldn't reach the server. Please check your connection and try again.";

            return { ok: false, status: 0, body: { error: message } };
        } finally {
            clearTimeout(timer);
        }
    }

    function messageFrom(result) {
        return (result.body && result.body.error) || "Something went wrong. Please try again.";
    }

    function formatSender(sender) {
        if (sender.type === "phone") {
            const digits = sender.value.replace(/\D/g, "");

            if (digits.length === 11 && digits.startsWith("1")) {
                return `+1 (${digits.slice(1, 4)}) ${digits.slice(4, 7)}-${digits.slice(7)}`;
            }
        }

        return sender.value;
    }

    function formatWhen(iso) {
        const date = new Date(iso);

        if (Number.isNaN(date.getTime())) return "";

        return date.toLocaleString(undefined, { year: "numeric", month: "short", day: "numeric", hour: "numeric", minute: "2-digit" });
    }

    function categoryName(code) {
        const found = state.categories.find(c => c.code === code);
        return found ? found.name : code;
    }

    function updateNav() {
        const link = document.getElementById("navAlerts");
        const badge = document.getElementById("navAlertsBadge");
        if (!link || !badge) return;

        link.hidden = !state.user;

        const count = state.user ? state.unread : 0;
        badge.hidden = count <= 0;
        badge.textContent = count > 99 ? "99+" : String(count);

        if (count > 0) link.setAttribute("aria-label", `Alerts, ${count} unread`);
        else link.removeAttribute("aria-label");
    }

    async function refreshBadge() {
        if (!state.user) return;

        const result = await api("/api/alerts?pageSize=1");

        if (result.status === 401) {
            state.user = null;
            state.unread = 0;
            updateNav();
            return;
        }

        if (result.ok && result.body) {
            state.unread = result.body.unread || 0;
            updateNav();
        }
    }

    function startPolling() {
        stopPolling();
        state.timer = setInterval(() => {
            if (document.visibilityState === "visible") refreshBadge();
        }, ALERT_CONFIG.POLL_MS);
    }

    function stopPolling() {
        if (state.timer) clearInterval(state.timer);
        state.timer = null;
    }

    function currentView() {
        return window.location.hash.replace(/^#/, "").split("?")[0];
    }

    function renderMessage(root, title, text, withSignIn) {
        root.replaceChildren(
            el("h1", { text: "Scam alerts" }),
            el("div", { class: "state" },
                el("h2", { text: title }),
                el("p", { text }),
                withSignIn
                    ? el("div", { class: "row" },
                        el("button", { class: "primary", type: "button", text: "Sign in", onclick: () => { window.location.hash = "#sign-in?next=alerts"; } })
                    )
                    : null
            )
        );
        state.rendered = false;
    }

    function buildShell(root) {
        ui.settingsBox = el("div", { class: "panel alert-settings" });
        ui.status = el("p", { class: "db-status", role: "status", "aria-live": "polite" });
        ui.tabs = el("div", { class: "alert-tabs", role: "tablist", "aria-label": "Show alerts" });
        ui.markAll = el("button", { type: "button", class: "alert-markall", text: "Mark all as read", onclick: onMarkAll });
        ui.list = el("div", { id: "alertList" });
        ui.pager = el("nav", { class: "pager hidden", "aria-label": "Alert pages" });

        root.replaceChildren(
            el("h1", { text: "Scam alerts" }),
            el("p", {
                class: "lede",
                text: "Choose the kinds of scam and the keywords you care about. When our moderators approve a new report that matches, you'll see an alert here."
            }),
            ui.settingsBox,
            el("h2", { class: "alert-heading", text: "Your alerts" }),
            el("div", { class: "alert-bar" }, ui.tabs, ui.markAll),
            ui.status,
            ui.list,
            ui.pager
        );

        state.rendered = true;
    }

    function renderSettings() {
        const d = state.draft;
        const box = ui.settingsBox;

        ui.formError = el("div", { class: "err alert-err hidden", role: "alert" });
        ui.saved = el("span", { class: "hint alert-saved", role: "status", "aria-live": "polite" });

        ui.keywordInput = el("input", {
            id: "alertKeyword",
            type: "text",
            maxlength: state.limits.maxKeywordLength,
            autocomplete: "off",
            placeholder: "e.g. gift card, Bitcoin ATM, canada-post",
            "aria-describedby": "alertKeywordHint",
            onkeydown: event => {
                if (event.key === "Enter") {
                    event.preventDefault();
                    addKeyword();
                }
            }
        });

        ui.addKeyword = el("button", { type: "button", text: "Add", onclick: addKeyword });
        ui.chips = el("ul", { class: "alert-chips", "aria-label": "Your keywords" });
        ui.saveBtn = el("button", { class: "primary", type: "submit", text: "Save alert settings" });

        const topics = el("fieldset", { class: "alert-topics" },
            el("legend", { class: "field", text: "Types of scam" }),
            el("div", { class: "alert-topiclist" },
                state.categories.map(c => {
                    const id = `alertTopic-${c.code}`;

                    return el("label", { class: "alert-check", for: id },
                        el("input", {
                            id,
                            type: "checkbox",
                            checked: d.topics.includes(c.code),
                            onchange: event => {
                                d.topics = event.currentTarget.checked
                                    ? [...d.topics, c.code]
                                    : d.topics.filter(code => code !== c.code);
                                clearSavedNote();
                                renderHint();
                            }
                        }),
                        el("span", { text: c.name })
                    );
                })
            )
        );

        ui.hint = el("p", { class: "hint alert-hint" });

        const form = el("form", { id: "alertForm", novalidate: true, onsubmit: onSave },
            el("label", { class: "alert-check alert-master", for: "alertEnabled" },
                el("input", {
                    id: "alertEnabled",
                    type: "checkbox",
                    checked: d.enabled,
                    onchange: event => { d.enabled = event.currentTarget.checked; clearSavedNote(); renderHint(); }
                }),
                el("span", { text: "Alert me when a matching report is approved" })
            ),
            topics,
            el("div", { class: "alert-keywords" },
                el("label", { class: "field", for: "alertKeyword", text: "Keywords" }),
                el("div", { class: "alert-add" }, ui.keywordInput, ui.addKeyword),
                el("p", {
                    class: "hint",
                    id: "alertKeywordHint",
                    text: `Up to ${state.limits.maxKeywords}. Whole words or phrases; capital letters don't matter. A keyword also matches the website, email or phone number a report is about.`
                }),
                ui.chips
            ),
            ui.hint,
            ui.formError,
            el("div", { class: "row" }, ui.saveBtn, ui.saved)
        );

        box.replaceChildren(
            el("h2", { text: "Your alert settings" }),
            form,
            el("p", { class: "hint alert-note", text: "Alerts only come from reports a moderator has approved. They appear on this page and in the menu. We don't send emails or text messages. You'll only get alerts for reports approved after you save." })
        );

        renderChips();
        renderHint();
    }

    function renderChips() {
        const d = state.draft;

        ui.chips.replaceChildren(
            ...d.keywords.map(word =>
                el("li", { class: "alert-chip" },
                    el("span", { text: word }),
                    el("button", {
                        type: "button",
                        class: "alert-chip-x",
                        "aria-label": `Remove keyword ${word}`,
                        text: "×",
                        onclick: () => {
                            d.keywords = d.keywords.filter(k => k !== word);
                            clearSavedNote();
                            renderChips();
                            renderHint();
                            ui.keywordInput.focus();
                        }
                    })
                )
            )
        );

        ui.addKeyword.disabled = d.keywords.length >= state.limits.maxKeywords;
    }

    function renderHint() {
        const d = state.draft;
        let text = "";

        if (d.enabled && !d.topics.length && !d.keywords.length) {
            text = "Choose at least one type of scam or one keyword to start getting alerts.";
        } else if (!d.enabled) {
            text = "Alerts are off. Your choices are kept, so you can turn them back on any time.";
        }

        ui.hint.textContent = text;
        ui.hint.hidden = !text;
    }

    function clearSavedNote() {
        if (ui.saved) ui.saved.textContent = "";
    }

    function showFormError(message) {
        ui.formError.textContent = message;
        ui.formError.classList.toggle("hidden", !message);
    }

    function addKeyword() {
        const d = state.draft;
        const word = ui.keywordInput.value.trim().replace(/\s+/g, " ");

        showFormError("");
        if (!word) return;

        const length = [...word].length;

        if (length < state.limits.minKeywordLength || length > state.limits.maxKeywordLength) {
            showFormError(`Keywords need to be between ${state.limits.minKeywordLength} and ${state.limits.maxKeywordLength} characters.`);
            return;
        }

        if (!/[\p{L}\p{N}]/u.test(word)) {
            showFormError("A keyword needs at least one letter or number.");
            return;
        }

        if (d.keywords.some(k => k.toLowerCase() === word.toLowerCase())) {
            ui.keywordInput.value = "";
            return;
        }

        if (d.keywords.length >= state.limits.maxKeywords) {
            showFormError(`You can add up to ${state.limits.maxKeywords} keywords. Remove one to add another.`);
            return;
        }

        d.keywords = [...d.keywords, word];
        ui.keywordInput.value = "";
        clearSavedNote();
        renderChips();
        renderHint();
        ui.keywordInput.focus();
    }

    async function onSave(event) {
        event.preventDefault();
        if (state.saving) return;

        // add whatever is still in the keyword box first
        if (ui.keywordInput.value.trim()) {
            addKeyword();
            if (ui.keywordInput.value.trim()) return; // invalid, error is already shown
        }

        showFormError("");
        clearSavedNote();
        state.saving = true;
        ui.saveBtn.disabled = true;
        ui.saveBtn.textContent = "Saving…";

        const result = await api("/api/alert-settings", {
            method: "POST",
            body: JSON.stringify(state.draft)
        });

        state.saving = false;
        ui.saveBtn.disabled = false;
        ui.saveBtn.textContent = "Save alert settings";

        if (result.status === 401) {
            sessionEnded();
            return;
        }

        if (!result.ok) {
            showFormError(messageFrom(result));
            return;
        }

        applySettings(result.body);
        renderChips();
        renderHint();
        ui.saved.textContent = "Saved.";

        loadAlerts(); // empty-list message depends on the settings
    }

    function applySettings(body) {
        const clean = {
            enabled: Boolean(body.enabled),
            topics: Array.isArray(body.topics) ? body.topics.slice() : [],
            keywords: Array.isArray(body.keywords) ? body.keywords.slice() : []
        };

        state.settings = clean;
        state.draft = { enabled: clean.enabled, topics: clean.topics.slice(), keywords: clean.keywords.slice() };

        if (body.limits) state.limits = { ...state.limits, ...body.limits };
    }

    function showLoading() {
        ui.status.textContent = "Loading…";
        ui.list.replaceChildren(
            el("div", { class: "state skeleton", "aria-hidden": "true" },
                el("div", { class: "bar w40" }),
                el("div", { class: "bar w90" }),
                el("div", { class: "bar w70" })
            )
        );
        ui.pager.classList.add("hidden");
    }

    function showListError(message) {
        ui.status.textContent = "";
        ui.pager.classList.add("hidden");
        ui.list.replaceChildren(
            el("div", { class: "state fail", role: "alert" },
                el("h2", { text: "We couldn't load your alerts" }),
                el("p", { text: message }),
                el("div", { class: "row" }, el("button", { type: "button", text: "Try again", onclick: loadAlerts }))
            )
        );
    }

    function safeLink(link) {
        return typeof link === "string" && LINK_PATTERN.test(link) ? link : "#database";
    }

    function matchedText(alert) {
        const parts = [];

        if (alert.matched && alert.matched.topic) parts.push(`type of scam: ${alert.category.name}`);

        if (alert.matched && alert.matched.keywords && alert.matched.keywords.length) {
            const words = alert.matched.keywords.map(k => `"${k}"`).join(", ");
            parts.push(`${alert.matched.keywords.length === 1 ? "keyword" : "keywords"}: ${words}`);
        }

        return parts.length ? `Why you got this: ${parts.join(" · ")}` : "";
    }

    function alertCard(alert) {
        const why = matchedText(alert);

        const card = el("article", { class: `report alert-card${alert.read ? "" : " unread"}`, "data-alert-id": String(alert.id) },
            el("div", { class: "report-head" },
                alert.read ? null : el("span", { class: "tag alert-new", text: "New" }),
                el("span", { class: "tag cat", text: alert.category.name }),
                alert.sender
                    ? el("span", { class: "sender" },
                        el("span", { class: "sender-type", text: SENDER_LABELS[alert.sender.type] || alert.sender.type }),
                        el("code", { text: formatSender(alert.sender) })
                    )
                    : null
            ),
            el("p", { class: "report-body" }, renderRedacted(alert.summary)),
            why ? el("p", { class: "alert-why", text: why }) : null,
            el("div", { class: "alert-actions" },
                el("a", {
                    class: "alert-link",
                    href: safeLink(alert.link),
                    // opening the report marks the alert read
                    onclick: () => { if (!alert.read) markRead([alert.id], false); }
                }, "View the full report in the database →"),
                alert.read ? null : el("button", {
                    type: "button",
                    class: "linklike",
                    text: "Mark as read",
                    onclick: () => markRead([alert.id], true)
                })
            ),
            el("p", { class: "meta", text: formatWhen(alert.createdAt) })
        );

        return card;
    }

    function renderTabs() {
        const tab = (value, label) => el("button", {
            type: "button",
            class: "alert-tab",
            role: "tab",
            "aria-selected": String(state.filter === value),
            text: label,
            onclick: () => {
                if (state.filter === value) return;
                state.filter = value;
                state.page = 1;
                renderTabs();
                loadAlerts();
            }
        });

        ui.tabs.replaceChildren(tab("all", "All"), tab("unread", state.unread ? `Unread (${state.unread})` : "Unread"));
        ui.markAll.disabled = state.unread === 0;
    }

    function renderEmpty() {
        ui.pager.classList.add("hidden");

        const configured = state.settings && state.settings.enabled && (state.settings.topics.length || state.settings.keywords.length);
        let title = "No alerts yet";
        let text = "When a moderator approves a new report that matches your settings, it will show up here.";

        if (state.filter === "unread") {
            title = "You're all caught up";
            text = "You have no unread alerts.";
        } else if (!configured) {
            text = "Choose at least one type of scam or keyword above and save, then new matching reports will show up here.";
        }

        ui.status.textContent = "";
        ui.list.replaceChildren(
            el("div", { class: "state" },
                el("h2", { text: title }),
                el("p", { text }),
                el("div", { class: "row" },
                    el("button", { type: "button", text: "Browse the scam database", onclick: () => { window.location.hash = "#database"; } })
                )
            )
        );
    }

    function renderPager(page, totalPages) {
        if (totalPages <= 1) {
            ui.pager.classList.add("hidden");
            return;
        }

        ui.pager.classList.remove("hidden");
        ui.pager.replaceChildren(
            el("button", { type: "button", text: "← Previous", disabled: page <= 1, onclick: () => goToPage(page - 1) }),
            el("span", { class: "hint", text: `Page ${page} of ${totalPages}` }),
            el("button", { type: "button", text: "Next →", disabled: page >= totalPages, onclick: () => goToPage(page + 1) })
        );
    }

    function goToPage(page) {
        state.page = page;
        loadAlerts();
        ui.status.scrollIntoView({ behavior: "smooth", block: "start" });
    }

    let listToken = 0;

    async function loadAlerts() {
        const token = ++listToken;
        showLoading();

        const params = new URLSearchParams({ page: String(state.page), pageSize: String(ALERT_CONFIG.PAGE_SIZE) });
        if (state.filter === "unread") params.set("filter", "unread");

        const result = await api(`/api/alerts?${params}`);

        if (token !== listToken || !state.rendered) return; // stale response

        if (result.status === 401) {
            sessionEnded();
            return;
        }

        if (!result.ok || !result.body) {
            showListError(messageFrom(result));
            return;
        }

        const data = result.body;
        state.unread = data.unread || 0;
        updateNav();
        renderTabs();

        // the last page can be empty after marking read
        const totalPages = Math.max(1, Math.ceil(data.total / data.pageSize));
        if (data.page > totalPages) {
            state.page = totalPages;
            loadAlerts();
            return;
        }

        if (!data.alerts.length) {
            renderEmpty();
            return;
        }

        const noun = data.total === 1 ? "alert" : "alerts";
        ui.status.textContent = state.filter === "unread"
            ? `${data.total.toLocaleString()} unread ${noun}`
            : `${data.total.toLocaleString()} ${noun}${state.unread ? `, ${state.unread.toLocaleString()} unread` : ""}`;

        ui.list.replaceChildren(...data.alerts.map(alertCard));
        renderPager(data.page, totalPages);
    }

    async function markRead(ids, reload) {
        const result = await api("/api/alerts-read", {
            method: "POST",
            body: JSON.stringify(ids ? { ids } : { all: true })
        });

        if (result.status === 401) {
            sessionEnded();
            return;
        }

        if (result.ok && result.body) {
            state.unread = result.body.unread || 0;
            updateNav();
        }

        if (reload && state.rendered) loadAlerts();
    }

    async function onMarkAll() {
        ui.markAll.disabled = true;
        await markRead(null, true);
    }

    function sessionEnded() {
        state.user = null;
        state.unread = 0;
        stopPolling();
        updateNav();

        const root = document.getElementById("v-alerts");
        if (root && currentView() === "alerts") {
            renderMessage(root, "Please sign in again", "Your session has ended.", true);
        }
    }

    async function openPage() {
        const root = document.getElementById("v-alerts");
        if (!root) return;

        if (!state.authKnown) {
            root.replaceChildren(el("h1", { text: "Scam alerts" }), el("p", { class: "hint", role: "status", text: "Loading…" }));
            return; // authchange will call this again
        }

        if (!state.user) {
            renderMessage(root, "Sign in to get scam alerts", "Alerts are for members. With an account you can choose the scams and keywords you want to hear about, and we'll show an alert here when a matching report is approved.", true);
            return;
        }

        if (!state.rendered) {
            buildShell(root);
            ui.settingsBox.replaceChildren(el("p", { class: "hint", role: "status", text: "Loading your settings…" }));

            const [settings, cats] = await Promise.all([api("/api/alert-settings"), api("/api/categories")]);

            if (!state.rendered) return;

            if (settings.status === 401) {
                sessionEnded();
                return;
            }

            if (!settings.ok || !settings.body) {
                ui.settingsBox.replaceChildren(
                    el("div", { class: "state fail", role: "alert" },
                        el("h2", { text: "We couldn't load your settings" }),
                        el("p", { text: messageFrom(settings) }),
                        el("div", { class: "row" }, el("button", { type: "button", text: "Try again", onclick: () => { state.rendered = false; openPage(); } }))
                    )
                );
                return;
            }

            state.categories = cats.ok && Array.isArray(cats.body) ? cats.body : [];
            applySettings(settings.body);
            renderSettings();
        }

        state.page = 1;
        renderTabs();
        loadAlerts();
    }

    function onAuthChange(event) {
        const who = event.detail && event.detail.user;
        const changedPerson = (who && who.email) !== (state.user && state.user.email);

        state.authKnown = true;
        state.user = who || null;

        if (changedPerson) {
            // different user (or signed out): reset
            state.rendered = false;
            state.settings = state.draft = null;
            state.unread = 0;
            state.filter = "all";
            state.page = 1;
        }

        updateNav();

        if (state.user) {
            refreshBadge();
            startPolling();
        } else {
            stopPolling();
        }

        if (currentView() === "alerts") openPage();
    }

    function onViewChange(event) {
        if (event.detail.view !== "alerts") return;

        openPage();
    }

    document.addEventListener("authchange", onAuthChange);
    document.addEventListener("viewchange", onViewChange);

    // in case auth.js finished loading the user before this script was added
    if (window.ScamShieldAuth && window.ScamShieldAuth.ready) {
        window.ScamShieldAuth.ready.then(() => {
            if (!state.authKnown) onAuthChange({ detail: { user: window.ScamShieldAuth.user } });
        });
    }

    // check again when the tab becomes visible
    document.addEventListener("visibilitychange", () => {
        if (document.visibilityState === "visible") refreshBadge();
    });
})();
