"use strict";
const $ = selector => document.querySelector(selector);
const page = document.body.dataset.page;
const errorBox = $("#error");
let chart;

function theme(light) {
    document.documentElement.classList.toggle("light", light);
    $("#theme").textContent = light ? "☾" : "☼";
    if (chart) draw();
}
try {
    theme(localStorage.theme === "light");
} catch {
    theme(false);
}
$("#theme").onclick = () => {
    theme(!document.documentElement.classList.contains("light"));
    try {
        localStorage.theme = document.documentElement.className;
    } catch {}
};

function element(tag, text, cls = "") {
    const node = document.createElement(tag);
    node.textContent = text;
    node.className = cls;
    return node;
}

async function api(path, method = "GET", data) {
    errorBox.textContent = "";
    const response = await fetch("/api/" + path, {
        method,
        headers: {
            "Content-Type": "application/json",
            "X-ScamShield": "1"
        },
        body: JSON.stringify(data)
    });
    if (!response.headers.get("content-type")?.includes("application/json")) {
        throw Error("Service unavailable. Please retry shortly.");
    }
    const result = await response.json();
    if (!response.ok) throw Error(result.error);
    return result;
}

function showError(e) {
    errorBox.textContent = e.message || "Scan unavailable. Please try again.";
    errorBox.scrollIntoView({
        block: "center"
    });
}

if ($("form")) {
    const field = $("#value");
    const result = $("#result");
    const samples = page === "message" ?
        ["URGENT! Your account is locked. Verify your password immediately at https://login.example", "Can we meet at the library tomorrow at noon?"] :
        ["http://bank.example@192.0.2.1/login", "https://example.org"];
    field.oninput = () => {
        result.hidden = true;
        errorBox.textContent = "";
    };
    document.querySelectorAll("[data-example]").forEach(btn => {
        btn.onclick = () => {
            field.value = samples[btn.dataset.example];
            field.oninput();
        };
    });
    $("form").onsubmit = async event => {
        event.preventDefault();
        const button = $(".primary");
        button.disabled = true;
        result.hidden = true;
        const value = field.value;
        try {
            const {
                score,
                level,
                signals
            } = await api(page, "POST", {
                value,
                save: $("#save").checked
            });
            if (value !== field.value) return;
            result.replaceChildren(element("h2", level + " risk · " + score + "/100", level));
            if (signals.reduce((sum, item) => sum + item[0], 0) > 100) {
                result.append(element("p", "The combined score is capped at 100."));
            }
            for (const [points, reason] of signals) result.append(element("p", "+" + points + " · " + reason));
            if (!signals.length) result.append(element("p", "No supported warning signs matched. Other threats may still be present."));
            result.append(element("h3", "Recommended next steps"),
                element("p", (score >= 65 ? "Stop interacting. Report the sender or site. " :
                        score >= 30 ? "Pause before replying or paying. " : "Check the sender and destination carefully. ") +
                    "Verify through an official app or known number. Never share passwords or codes. If you shared credentials, change them through the official service."));
            result.hidden = false;
            result.scrollIntoView({
                block: "center"
            });
        } catch (e) {
            showError(e);
        } finally {
            button.disabled = false;
        }
    };
}

let records = [];
const risk = score => score >= 65 ? "High" : score >= 30 ? "Medium" : "Low";
const date = row => new Date(row.created * 1000);
let historyQueue = Promise.resolve();
function refresh(method, suffix = "") {
    historyQueue = historyQueue.then(() => loadHistory(method, suffix));
}
async function loadHistory(method, suffix) {
    try {
        records = await api("history" + suffix, method);
        draw();
    } catch (e) {
        showError(e);
    }
}

function draw() {
    const period = $("#period");
    const days = Array.from({
        length: period ? Number(period.value) : 0
    }, (_, i) => {
        const day = new Date();
        day.setDate(day.getDate() - Number(period.value) + i + 1);
        return day;
    });
    const shown = period ? records.filter(r =>
        days.some(d => d.toDateString() === date(r).toDateString())) : records;
    const levels = ["High", "Medium", "Low"];
    document.querySelectorAll(".stats strong").forEach((node, i) => {
        node.textContent = i ? shown.filter(r => risk(r.score) === levels[i - 1]).length : shown.length;
    });
    if ($("canvas")) {
        const css = getComputedStyle(document.documentElement);
        Chart.defaults.color = css.getPropertyValue("--dim");
        if (chart) chart.destroy();
        chart = new Chart($("canvas"), {
            type: "bar",
            data: {
                labels: days.map(d => d.toLocaleDateString(undefined, {
                    month: "short",
                    day: "numeric"
                })),
                datasets: levels.map((level, i) => ({
                    label: level,
                    backgroundColor: css.getPropertyValue(["--red", "--yellow", "--accent"][i]),
                    data: days.map(d => shown.filter(r => risk(r.score) === level && date(r).toDateString() === d.toDateString()).length)
                }))
            },
            options: {
                maintainAspectRatio: false,
                animation: !matchMedia("(prefers-reduced-motion: reduce)").matches,
                scales: {
                    x: {
                        stacked: true,
                        grid: {
                            display: false
                        }
                    },
                    y: {
                        stacked: true,
                        beginAtZero: true,
                        ticks: {
                            precision: 0
                        }
                    }
                }
            }
        });
        const messages = shown.filter(r => r.kind === "message").length;
        $("#summary").textContent = messages + " message scans · " + (shown.length - messages) + " URL scans";
    }
    const list = $("#records");
    list.replaceChildren();
    if (!shown.length) list.append(element("p", "No saved scans in this period. Scan a message or URL to get started."));
    for (const row of shown.slice(0, period ? 5 : shown.length)) {
        const line = element("div", "", "record");
        line.append(element("strong", row.kind === "url" ? "URL" : "Message"), element("time", date(row).toLocaleString()),
            element("b", risk(row.score) + " · " + row.score, risk(row.score)));
        if (!period) {
            const remove = element("button", "Delete");
            remove.onclick = () => refresh("DELETE", "/" + row.id);
            line.append(remove);
        }
        list.append(line);
    }
}
if ($("#records")) {
    if ($("#period")) $("#period").onchange = draw;
    if ($("#clear")) $("#clear").onclick = () => {
        if (confirm("Delete all saved scans for this session?")) refresh("DELETE");
    };
    refresh("GET");
    window.addEventListener("pageshow", e => {
        if (e.persisted) refresh("GET");
    });
}