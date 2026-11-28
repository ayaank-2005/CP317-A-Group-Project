
// REP-2: Recurring Report Sender
// Groups eligible reports by area and telephone number.
// Access is restricted to signed-in fraud specialists.

(function () {

    const CONFIG = {
        API_BASE: "",
        TIMEOUT: 15000
    };

    const state = {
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

    // Retrieve information from the backend.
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
                        Accept: "application/json"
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

    // Display access restriction messages.

// Display access restriction and sign-in form.
function showAccessDenied(message, signIn = false) {

    state.requestID++;

    const root = getRoot();

    if (!root) return;

    const panel = el("div", { class: "panel" },

        el("h2", {
            text: "Access Restricted"
        }),

        el("p", {
            text: message
        })
    );

    if (signIn) {

        const email = el("input", {
            id: "analystEmail",
            type: "email",
            placeholder: "Email address",
            autocomplete: "username",
            required: ""
        });

        const password = el("input", {
            id: "analystPassword",
            type: "password",
            placeholder: "Password",
            autocomplete: "current-password",
            required: ""
        });

        const status = el("p", {
            class: "err",
            role: "alert"
        });

        const submit = el("button", {
            type: "submit",
            class: "primary",
            text: "Sign in"
        });

        const form = el("form", {

            onsubmit: async event => {

                event.preventDefault();

                const requestID = ++state.requestID;

                status.textContent = "Signing in...";
                submit.disabled = true;

                try {

                    const response = await fetch(
                        "/api/auth/login",
                        {
                            method: "POST",
                            credentials: "same-origin",
                            headers: {
                                "Content-Type": "application/json"
                            },
                            body: JSON.stringify({
                                email: email.value.trim(),
                                password: password.value
                            })
                        }
                    );

                    const result = await response.json();

                    if (requestID !== state.requestID) return;

                    if (!response.ok) {

                        status.textContent =
                            result.error || "Unable to sign in.";

                        return;
                    }

                    checkAccess();

                } catch {

                    status.textContent =
                        "Unable to connect to the server.";

                } finally {

                    password.value = "";
                    submit.disabled = false;
                }
            }

        },

            el("label", {
                class: "field",
                for: "analystEmail",
                text: "Email"
            }),

            email,

            el("label", {
                class: "field",
                for: "analystPassword",
                text: "Password"
            }),

            password,
            status,
            submit
        );

        panel.append(form);

    } else {

        panel.append(

            el("button", {
                type: "button",
                text: "Sign out",
                onclick: signOut
            })
        );
    }

    root.replaceChildren(

        el("h1", {
            text: "Recurring Report Senders"
        }),

        panel
    );
}

// Sign out and clear private reporting data.
async function signOut() {

    const requestID = ++state.requestID;

    const root = getRoot();

    if (!root) return;

    root.textContent = "Signing out...";

    try {

        const response = await fetch(
            "/api/auth/logout",
            {
                method: "POST",
                credentials: "same-origin"
            }
        );

        if (requestID !== state.requestID) return;

        if (!response.ok) {
            throw new Error("Unable to sign out.");
        }

        checkAccess();

    } catch {

        if (requestID !== state.requestID) return;

        root.replaceChildren(
            el("p", {
                text: "Unable to sign out. Please try again."
            }),
            el("button", {
                type: "button",
                text: "Retry",
                onclick: signOut
            })
        );
    }
}

    // Check the current user's account.
    async function checkAccess() {

        const requestID = ++state.requestID;

        const root = getRoot();

        if (!root) return;

        root.textContent = "Checking account access...";

        const result = await api("/api/auth/me");

        if (requestID !== state.requestID) return;

        if (!result.ok) {

            root.textContent =
                result.body?.error ||
                "Unable to verify account access.";

            return;
        }

        const user = result.body?.user;

        if (!user) {

            showAccessDenied(
                "Please sign in to access recurring reports.",
                true
            );

            return;
        }

        if (user.role !== "analyst") {

            showAccessDenied(
                "This page is restricted to fraud specialists."
            );

            return;
        }

        loadGroups();
    }

    // Handle unsuccessful API requests.
    function handleError(result, container) {

        if (result.status === 401) {

            showAccessDenied(
                "Please sign in to access recurring reports.",
                true
            );

            return true;
        }

        if (result.status === 403) {

            showAccessDenied(
                "Fraud specialist access required."
            );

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

    // Retrieve grouped reports.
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
                    onclick: checkAccess
    }),

            el("button", {
                    type: "button",
                    text: "Sign out",
                    onclick: signOut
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

        if (!Array.isArray(result.body)) {

            results.textContent =
                "Unexpected server response.";

            return;
        }

        displayGroups(result.body, results, details);
    }

    // Display grouped telephone numbers.
    function displayGroups(groups, container, details) {

        container.replaceChildren();

        if (!groups.length) {

            container.textContent =
                "No eligible telephone reports found.";

            return;
        }

        // Order groups from highest to lowest report count.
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
            (sum, group) =>
                sum + Number(group.reportCount),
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

            container.textContent =
                "Unexpected server response.";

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

        // Organize individual submissions by reporter.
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

    // Check access whenever the page is opened.
    document.addEventListener("viewchange", event => {

        if (event.detail.view === "recurring") {

            checkAccess();

        } else {

            // Clear private report data when leaving.
            state.requestID++;

            getRoot()?.replaceChildren();
        }
    });

    // Clear private information when authentication changes.
    document.addEventListener("authchange", () => {

        state.requestID++;

        getRoot()?.replaceChildren();

        if (window.location.hash === "#recurring") {

            checkAccess();
        }
    });

})();
