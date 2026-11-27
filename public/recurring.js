
// REP-2: Recurring Report Sender
// Groups eligible reports by area and telephone number.
// Restricted to authorized fraud specialists.

(function () {

    const CONFIG = {
        API_BASE: "",
        TIMEOUT: 15000
    };

    const state = {
        key: "",
        requestID: 0
    };

    // Create HTML elements safely.
    function el(tag, props = {}, ...children) {

        const node = document.createElement(tag);

        Object.entries(props).forEach(([key, value]) => {

            if (value === undefined || value === null) return;

            if (key === "class") node.className = value;
            else if (key === "text") node.textContent = value;
            else if (key.startsWith("on")) {
                node.addEventListener(key.slice(2), value);
            }
            else node.setAttribute(key, value);
        });

        children.flat().forEach(child => {

            if (child === null || child === undefined) return;

            node.append(
                child.nodeType
                    ? child
                    : document.createTextNode(String(child))
            );
        });

        return node;
    }

    // Retrieve reporting data from the server.
    async function api(path) {

        const controller = new AbortController();

        const timer = setTimeout(
            () => controller.abort(),
            CONFIG.TIMEOUT
        );

        try {

            const response = await fetch(
                `${CONFIG.API_BASE}${path}`,
                {
                    credentials: "same-origin",
                    signal: controller.signal,
                    cache: "no-store",
                    headers: {
                        Accept: "application/json",
                        "X-Analyst-Key": state.key
                    }
                }
            );

            let body = null;

            try {
                body = await response.json();
            } catch {
                // No JSON returned.
            }

            return {
                ok: response.ok,
                status: response.status,
                body
            };

        } catch {

            return {
                ok: false,
                status: 0,
                body: {
                    error: "Unable to connect to the server."
                }
            };

        } finally {
            clearTimeout(timer);
        }
    }

    // Format telephone numbers.
    function formatPhone(phone) {

        const digits = String(phone).replace(/\D/g, "");

        if (digits.length === 11 && digits.startsWith("1")) {

            return `+1 (${digits.slice(1, 4)}) ` +
                `${digits.slice(4, 7)}-${digits.slice(7)}`;
        }

        return phone;
    }

    // Format submission dates.
    function formatDate(iso) {

        const date = new Date(iso);

        if (Number.isNaN(date.getTime())) return "";

        return date.toLocaleString();
    }

    // Find the recurring reports page.
    function getRoot() {
        return document.getElementById("v-recurring");
    }

    // Display the fraud specialist access gate.
    function showGate(message = "") {

        state.requestID++;

        const root = getRoot();

        if (!root) return;

        const key = el("input", {
            id: "analystKey",
            type: "password",
            autocomplete: "off",
            required: "",
            maxlength: 200
        });

        const error = el("p", {
            class: "err",
            role: "alert",
            text: message
        });

        const form = el("form", {

            class: "panel",

            onsubmit: event => {

                event.preventDefault();

                if (!key.value.trim()) {

                    error.textContent =
                        "Please enter your access key.";

                    return;
                }

                state.key = key.value.trim();
                key.value = "";

                loadGroups();
            }

        },

            el("p", {
                text: "This page is restricted to fraud specialists."
            }),

            el("label", {
                class: "field",
                for: "analystKey",
                text: "Access key"
            }),

            key,
            error,

            el("button", {
                class: "primary",
                type: "submit",
                text: "View Recurring Reports"
            })
        );

        root.replaceChildren(

            el("h1", {
                text: "Recurring Report Senders"
            }),

            el("p", {
                class: "lede",
                text: "Analyze recurring reports by area and telephone number."
            }),

            form
        );
    }

    // Handle rejected or unsuccessful API requests.
    function handleError(result, container) {

        if (result.status === 401 ||
            result.status === 403) {

            state.key = "";

            showGate("Invalid access key or access denied.");

            return true;
        }

        if (!result.ok) {

            container.textContent =
                result.body?.error ||
                "Unable to retrieve reports.";

            return true;
        }

        return false;
    }

    // Retrieve grouped recurring reports.
    async function loadGroups() {

        const requestID = ++state.requestID;

        const root = getRoot();

        if (!root) return;

        const results = el("div", {
            id: "recurringResults",
            role: "status",
            text: "Loading reports..."
        });

        const details = el("div", {
            id: "recurringDetails"
        });

        root.replaceChildren(

            el("h1", {
                text: "Recurring Report Senders"
            }),

            el("p", {
                class: "lede",
                text: "Reports grouped by area and telephone number, ordered by report count."
            }),

            el("div", { class: "row" },

                el("button", {
                    class: "primary",
                    type: "button",
                    text: "Refresh Reports",
                    onclick: loadGroups
                }),

                el("button", {
                    type: "button",
                    text: "Lock",
                    onclick: lock
                })
            ),

            results,
            details
        );

        const result = await api(
            "/api/analytics/recurring"
        );

        if (requestID !== state.requestID) return;

        if (handleError(result, results)) return;

        const groups = result.body;

        if (!Array.isArray(groups)) {
            results.textContent = "Unexpected server response.";
            return;
        }

        displayGroups(groups, results, details);
    }

    // Display grouped reports in a table.
    function displayGroups(groups, container, details) {

        container.replaceChildren();

        if (!groups.length) {

            container.textContent =
                "No eligible telephone reports found.";

            return;
        }

        // Sort from highest to lowest report count.
        groups.sort(
            (a, b) => b.reportCount - a.reportCount
        );

        const table = el("table", {
            class: "recurring-table"
        });

        const header = el("thead", {},

            el("tr", {},

                el("th", { text: "Area Code" }),

                el("th", { text: "Telephone Number" }),

                el("th", { text: "Report Count" }),

                el("th", { text: "Details" })
            )
        );

        const body = el("tbody");

        groups.forEach(group => {

            body.append(

                el("tr", {},

                    el("td", {
                        text: group.areaCode
                    }),

                    el("td", {
                        text: formatPhone(
                            group.telephoneNumber
                        )
                    }),

                    el("td", {
                        text: group.reportCount
                    }),

                    el("td", {},

                        el("button", {
                            type: "button",
                            text: "View Reports",
                            onclick: () => loadReports(
                                group.telephoneNumber,
                                details
                            )
                        })
                    )
                )
            );
        });

        table.append(header, body);

        const total = groups.reduce(
            (sum, group) => sum + Number(group.reportCount),
            0
        );

        container.append(

            el("p", {
                text: `${groups.length} telephone groups containing ${total} reports.`
            }),

            table
        );
    }

    // Retrieve individual report submissions.
    async function loadReports(phone, container) {

        const requestID = ++state.requestID;

        container.textContent =
            "Loading individual reports...";

        const result = await api(
            "/api/analytics/recurring/reports?phone=" +
            encodeURIComponent(phone)
        );

        if (requestID !== state.requestID) return;

        if (handleError(result, container)) return;

        const reports = result.body;

        if (!Array.isArray(reports)) {
            container.textContent = "Unexpected server response.";
            return;
        }

        container.replaceChildren(

            el("h2", {
                text: `Reports for ${formatPhone(phone)}`
            })
        );

        if (!reports.length) {

            container.append(

                el("p", {
                    text: "No individual reports found."
                })
            );

            return;
        }

        // Group submissions by identified reporter.
        const reporters = new Map();

        reports.forEach(report => {

            const anonymous =
                !report.submittedBy ||
                report.submittedBy === "Anonymous";

            const person = anonymous
                ? `anonymous:${report.submissionId}`
                : `person:${report.submittedBy}`;

            if (!reporters.has(person)) {

                reporters.set(person, {
                    name: anonymous
                        ? "Anonymous reporter"
                        : report.submittedBy,
                    reports: []
                });
            }

            reporters.get(person).reports.push(report);
        });

        reporters.forEach(person => {

            const section = el("section", {
                class: "recurring-person"
            });

            section.append(

                el("h3", {
                    text: person.name
                }),

                el("p", {
                    text: `${person.reports.length} report(s) submitted`
                })
            );

            person.reports.forEach(report => {

                section.append(

                    el("article", {
                        class: "recurring-card"
                    },

                        el("p", {
                            text: `Submission ID: ${report.submissionId}`
                        }),

                        el("p", {
                            text: `Submitted: ${formatDate(report.submittedAt)}`
                        }),

                        el("p", {
                            text: report.description
                        }),

                        el("a", {
                            href: "#database?report=" +
                                encodeURIComponent(report.reportId),
                            text: "View Public Scam Report"
                        })
                    )
                );
            });

            container.append(section);
        });
    }

    // Forget the access key and remove private data.
    function lock() {

        state.key = "";

        showGate();
    }

    // Display the page when selected.
    document.addEventListener("viewchange", event => {

        if (event.detail.view === "recurring") {

            if (state.key) {
                loadGroups();
            } else {
                showGate();
            }

        } else {

            // Remove credentials and reports when leaving.
            state.key = "";
            state.requestID++;

            getRoot()?.replaceChildren();
        }
    });

})();
