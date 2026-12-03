// Analytics page for fraud analysts

(function () {
    const CONFIG = { API_BASE: "", TIMEOUT: 15000 };

    const PERIODS = [
        ["week", "This week"],
        ["month", "Last 30 days"],
        ["quarter", "Last 90 days"],
        ["year", "Last 12 months"]
    ];

    const state = {
        rendered: false,
        period: "week",
        user: null,     
        requestId: 0    
    };

    const ui = {};

    function el(tag, props = {}, ...children) {
        const node = document.createElement(tag);

        Object.entries(props).forEach(([key, value]) => {
            if (value === undefined || value === null || value === false) return;

            if (key === "class") node.className = value;
            else if (key === "text") node.textContent = value;
            else if (key.startsWith("on")) node.addEventListener(key.slice(2), value);
            else node.setAttribute(key, value === true ? "" : value);
        });

        children.flat().forEach(child => {
            if (child === null || child === undefined || child === false) return;
            node.append(child.nodeType ? child : document.createTextNode(String(child)));
        });

        return node;
    }

    async function api(path, options = {}, accept = "application/json") {
        const controller = new AbortController();
        const timer = setTimeout(() => controller.abort(), CONFIG.TIMEOUT);

        try {
            const response = await fetch(`${CONFIG.API_BASE}${path}`, {
                credentials: "same-origin",
                signal: controller.signal,
                ...options,
                headers: {
                    Accept: accept,
                    ...(options.body ? { "Content-Type": "application/json" } : {})
                }
            });

            if (response.ok && accept === "text/csv") {
                if (response.headers.get("Content-Type")?.startsWith("text/csv")) {
                    return { ok: true, status: response.status, body: await response.blob() };
                }
                return { ok: false, status: response.status, body: { error: "The server didn't return a CSV file." } };
            }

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

    function errorText(result) {
        return (result.body && result.body.error) || "Something went wrong. Please try again.";
    }

    function plural(n, word) {
        return `${n} ${word}${n === 1 ? "" : "s"}`;
    }


    function buildShell(root) {
        ui.status = el("p", { class: "db-status", role: "status", "aria-live": "polite" });
        ui.body = el("div", { id: "analystBody" });
        ui.lock = el("button", { type: "button", class: "mod-lock", text: "Sign out", onclick: signOut });
        ui.who = el("span", { class: "hint" });
        ui.gate = el("div", { class: "hidden" });
        ui.exportButton = el("button", {
            class: "mod-lock hidden", type: "button", text: "Download CSV", onclick: downloadCSV
        });
        ui.exportStatus = el("div", { class: "hint", role: "status" });

        ui.period = el("select", {
            id: "analystPeriod",
            "aria-label": "Reporting period",
            onchange: event => {
                state.period = event.target.value;
                load();
            }
        }, PERIODS.map(([value, label]) => el("option", { value, text: label })));

        ui.app = el("div", { class: "hidden" },
            el("div", { class: "mod-bar" },
                el("div", { class: "analyst-period" },
                    el("label", { class: "field", for: "analystPeriod", text: "Reporting period" }),
                    ui.period
                ),
                ui.exportButton,
                ui.who,
                ui.lock
            ),
            ui.exportStatus,
            ui.status,
            ui.body
        );

        root.append(
            el("h1", { text: "Scam analytics" }),
            el("p", {
                class: "lede",
                text: "The most reported scams, how report volume is changing, and the domains and phone numbers reported most often. Only approved reports are counted; pending and rejected reports are ignored."
            }),
            ui.gate,
            ui.app
        );
    }

    // signing in 

    function showGate(message) {
        state.requestId++;
        ui.app.classList.add("hidden");
        ui.gate.classList.remove("hidden");
        ui.exportButton.classList.add("hidden");
        ui.exportStatus.textContent = "";

        const error = el("div", { class: "err mod-err", role: "alert" });
        if (message) {
            error.textContent = message;
            error.classList.remove("hidden");
        } else {
            error.classList.add("hidden");
        }

        const email = el("input", { id: "analyticsEmail", type: "email", autocomplete: "username", required: true, maxlength: 200 });
        const password = el("input", { id: "analyticsPassword", type: "password", autocomplete: "current-password", required: true, maxlength: 200 });
        const submit = el("button", { class: "primary", type: "submit", text: "Sign in" });

        ui.gate.replaceChildren(
            el("form", {
                class: "panel mod-gate",
                novalidate: true,
                onsubmit: async event => {
                    event.preventDefault();

                    if (!email.value.trim() || !password.value) {
                        error.textContent = "Enter your email and password.";
                        error.classList.remove("hidden");
                        return;
                    }

                    submit.disabled = true;
                    const result = await api("/api/auth/login", {
                        method: "POST",
                        body: JSON.stringify({ email: email.value.trim(), password: password.value })
                    });
                    password.value = "";
                    submit.disabled = false;

                    if (!result.ok) {
                        error.textContent = errorText(result);
                        error.classList.remove("hidden");
                        return;
                    }

                    state.user = result.body.user;
                    enter();
                }
            },
                el("p", { class: "flush", text: "This page is for fraud analysts. Sign in with your analyst account." }),
                el("label", { class: "field mod-gap", for: "analyticsEmail", text: "Email" }),
                email,
                el("label", { class: "field mod-gap", for: "analyticsPassword", text: "Password" }),
                password,
                error,
                el("div", { class: "row" }, submit)
            )
        );

        email.focus();
    }

    // Shows the dashboard if the signed-in account is an analyst, else doesn't
    function enter() {
        ui.exportButton.classList.toggle("hidden", state.user?.role !== "analyst");
        if (state.user && state.user.role === "analyst") {
            ui.gate.classList.add("hidden");
            ui.app.classList.remove("hidden");
            ui.who.textContent = `Signed in as ${state.user.email}`;
            ui.period.value = state.period;
            load();
            return;
        }

        ui.gate.classList.add("hidden");
        ui.app.classList.remove("hidden");
        ui.who.textContent = state.user ? `Signed in as ${state.user.email}` : "";
        showMessage("Fraud analysts only", "This account isn't a fraud analyst account. Sign out and sign in with an analyst account.");
    }

    async function signOut() {
        await api("/api/auth/logout", { method: "POST" });
        state.user = null;
        state.requestId++;
        ui.body.replaceChildren();
        ui.status.textContent = "";
        showGate("");
    }

    // Check for already signed in user
    async function start() {
        const mine = ++state.requestId;
        ui.status.textContent = "";
        ui.exportStatus.textContent = "";
        ui.exportButton.classList.add("hidden");

        const result = await api("/api/auth/me");
        if (mine !== state.requestId) return;

        if (result.status === 503) {
            ui.gate.classList.add("hidden");
            ui.app.classList.remove("hidden");
            ui.who.textContent = "";
            showMessage("Sign-in isn't available", errorText(result));
            return;
        }

        state.user = result.ok && result.body ? result.body.user : null;
        if (state.user) enter();
        else showGate("");
    }

    async function downloadCSV() {
        const user = state.user;
        const period = state.period;
        ui.exportButton.disabled = true;
        ui.exportStatus.textContent = "Preparing CSV download…";
        const result = await api(`/api/analytics/export?period=${encodeURIComponent(period)}`, {}, "text/csv");
        ui.exportButton.disabled = false;

        if (user !== state.user || ensureRoot().classList.contains("hidden")) return;
        if (result.status === 401) {
            state.user = null;
            showGate("Your session has ended. Please sign in again.");
            return;
        }
        if (result.status === 403) ui.exportButton.classList.add("hidden");
        if (!result.ok) {
            ui.exportStatus.textContent = errorText(result);
            return;
        }

        const url = URL.createObjectURL(result.body);
        const link = el("a", { href: url, download: `scam-analytics-${period}.csv` });
        document.body.append(link);
        link.click();
        link.remove();
        setTimeout(() => URL.revokeObjectURL(url), 1000);
        ui.exportStatus.textContent = "CSV download started.";
    }

    function showMessage(title, text) {
        ui.status.textContent = "";
        ui.body.replaceChildren(
            el("div", { class: "state" },
                el("h2", { text: title }),
                el("p", { text })
            )
        );
    }


    function emptyNote(message) {
        return el("p", { class: "note analyst-empty", text: message });
    }

    function section(title, ...content) {
        return el("section", { class: "panel analyst-section" }, el("h2", { text: title }), ...content);
    }

    function categoryList(categories, total) {
        if (!categories.length) return emptyNote("No approved reports in this period.");

        const max = categories[0].reports;

        return el("ol", { class: "analyst-rank" }, categories.map(c =>
            el("li", {},
                el("span", { class: "rank-name", text: c.name }),
                el("span", { class: "rank-bar", "aria-hidden": "true" },
                    el("span", { class: "rank-fill", style: `width:${Math.round(c.reports / max * 100)}%` })),
                el("span", { class: "rank-count", text: `${c.reports} (${Math.round(c.reports / total * 100)}%)` })
            )));
    }

    // Column chart of reports per day
    function trendChart(trend) {
        if (!trend.some(p => p.reports > 0)) return emptyNote("No approved reports in this period.");

        const max = Math.max(...trend.map(p => p.reports));
        const first = trend[0].date;
        const last = trend[trend.length - 1].date;

        return el("div", {},
            el("div", { class: "trend-bars", role: "img", "aria-label": `Reports per day, from ${first} to ${last}` },
                trend.map(p => el("div", { class: "trend-col", title: `${p.date}: ${plural(p.reports, "report")}` },
                    el("div", { class: "trend-bar", style: `height:${Math.round(p.reports / max * 100)}%` })))),
            el("div", { class: "trend-axis" }, el("span", { text: first }), el("span", { text: last })),
            el("details", { class: "trend-table" },
                el("summary", { text: "View as table" }),
                el("table", {},
                    el("thead", {}, el("tr", {}, el("th", { text: "Date" }), el("th", { text: "Reports" }))),
                    el("tbody", {}, trend.map(p => el("tr", {}, el("td", { text: p.date }), el("td", { text: String(p.reports) }))))))
        );
    }

    function senderList(senders, emptyMessage) {
        if (!senders.length) return emptyNote(emptyMessage);

        return el("ol", { class: "analyst-senders" }, senders.map(s =>
            el("li", {},
                el("code", { text: s.value }),
                el("span", { class: "rank-count", text: plural(s.reports, "report") })
            )));
    }

    function render(data) {
        ui.status.textContent = `${data.periodLabel} (${data.from} to ${data.to}): ${plural(data.totalReports, "approved report")}`;

        if (data.totalReports === 0) {
            ui.body.replaceChildren(
                el("div", { class: "state" },
                    el("h2", { text: "No approved reports for this period" }),
                    el("p", { text: "Try a longer reporting period, or check back once moderators approve more reports." })
                )
            );
            return;
        }

        ui.body.replaceChildren(
            section("Most reported scam categories", categoryList(data.categories, data.totalReports)),
            section("Report volume over time", trendChart(data.trend)),
            section("Most reported domains", senderList(data.topDomains, "No reported domains in this period.")),
            section("Most reported phone numbers", senderList(data.topPhones, "No reported phone numbers in this period."))
        );
    }

    async function load() {
        const mine = ++state.requestId;
        ui.status.textContent = "Loading…";

        const result = await api(`/api/analytics?period=${encodeURIComponent(state.period)}`);
        if (mine !== state.requestId) return; 

        if (result.status === 401) { 
            state.user = null;
            showGate("Your session has ended. Please sign in again.");
            return;
        }

        if (result.status === 403) {
            ui.exportButton.classList.add("hidden");
            showMessage("Fraud analysts only", errorText(result));
            return;
        }

        if (result.status === 503) {
            showMessage("Analytics isn't available", errorText(result));
            return;
        }

        if (!result.ok) {
            showMessage("We couldn't load the analytics", errorText(result));
            return;
        }

        render(result.body);
    }

    // routing 

    //just in case may be removed down the line
    function ensureRoot() {
        let root = document.getElementById("v-analyst");

        if (!root) {
            root = el("main", { id: "v-analyst", class: "hidden" });
            (document.querySelector(".wrap") || document.body).append(root);
        }

        return root;
    }

    ensureRoot();

    document.addEventListener("viewchange", event => {
        if (event.detail.view !== "analyst") {
            state.requestId++; 
            return;
        }

        const root = ensureRoot();

        if (!state.rendered) {
            buildShell(root);
            state.rendered = true;
        }

        start();
    });
})();
