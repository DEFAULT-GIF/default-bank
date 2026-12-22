"""Built-in demo banking apps for organization portals.

Each demo is a small static web app (HTML, CSS, JavaScript). It contains fake
data only and is labelled "DEMO · NO REAL MONEY". Importing a demo builds a
ZIP in memory and sends it through the same validation, security scan, storage
and two-admin approval flow as a normal uploaded bundle. No code is executed
on the server.
"""
from __future__ import annotations

import io
import zipfile
from typing import Any

DEMO_APPS: dict[str, dict[str, str]] = {
    "mobile-banking": {
        "name": "Demo Mobile Banking",
        "summary": "No real money. Mobile-style dashboard with a fake balance, quick actions and sample transactions.",
        "description": "Built-in demo · No real money · Mobile-style dashboard sample",
    },
    "transfer-desk": {
        "name": "Demo Transfer Desk",
        "summary": "No real money. Sample amount entry, fee preview and demo transfer button with fake funds.",
        "description": "Built-in demo · No real money · Transfer keypad and fee sample",
    },
    "spending-insights": {
        "name": "Demo Spending Insights",
        "summary": "No real money. Fake spending total and bar chart with simple category examples.",
        "description": "Built-in demo · No real money · Spending chart sample",
    },
}

BASE_CSS = """
*{box-sizing:border-box}
html,body{margin:0;min-height:100%}
body{
  font-family:"Segoe UI",system-ui,-apple-system,sans-serif;
  background:radial-gradient(circle at 15% 0%,rgba(201,244,63,.14),transparent 42%),#0a0d08;
  color:#f1f5e8;padding:18px;display:flex;justify-content:center;
}
.phone{width:100%;max-width:470px;display:flex;flex-direction:column;gap:14px}
.demo-banner{
  display:flex;align-items:center;justify-content:space-between;gap:8px;
  padding:9px 13px;border-radius:999px;border:1px solid rgba(201,244,63,.35);
  background:rgba(201,244,63,.1);color:#dcffa0;font-size:11px;font-weight:700;
  letter-spacing:.08em;text-transform:uppercase;
}
.demo-banner span:last-child{color:#93a086;font-weight:600}
.top{display:flex;align-items:center;justify-content:space-between;gap:10px}
.brand{display:flex;align-items:center;gap:10px}
.mark{width:38px;height:38px;border-radius:13px;background:#c9f43f;color:#0c1206;display:grid;place-items:center;font-weight:800;font-size:13px}
.brand strong{display:block;font-size:14px}
.brand small{display:block;color:#93a086;font-size:11px}
.card{
  background:linear-gradient(160deg,#192213 0%,#121a0f 100%);
  border:1px solid #2a351f;border-radius:22px;padding:18px;
}
.eyebrow{font-size:10px;text-transform:uppercase;letter-spacing:.11em;color:#93a086}
h1{font-size:23px;line-height:1.15;letter-spacing:-.03em;margin:4px 0 10px}
h2{font-size:15px;margin:0 0 10px}
.big{font-size:36px;font-weight:800;letter-spacing:-.04em;line-height:1.05}
.muted{color:#93a086;font-size:12px}
.chips{display:flex;gap:7px;flex-wrap:wrap;margin-top:12px}
.chip{padding:6px 11px;border-radius:999px;background:rgba(255,255,255,.05);border:1px solid #2a351f;font-size:11.5px}
.chip.lime{background:#c9f43f;color:#0c1206;border-color:transparent;font-weight:700}
.btn{
  border:0;border-radius:999px;padding:10px 14px;font:inherit;font-weight:650;
  cursor:pointer;background:#c9f43f;color:#0c1206;
}
.btn.ghost{background:rgba(255,255,255,.04);color:#f1f5e8;border:1px solid #2a351f}
.btn:active{transform:scale(.98)}
.actions{display:grid;grid-template-columns:repeat(4,1fr);gap:8px;margin-top:12px}
.action{
  display:flex;flex-direction:column;align-items:center;gap:6px;padding:10px 4px;
  border-radius:16px;background:#0f150c;border:1px solid #222c19;color:#e9f0dd;
  font:inherit;font-size:11px;cursor:pointer;
}
.action b{width:30px;height:30px;border-radius:999px;background:rgba(201,244,63,.14);display:grid;place-items:center;color:#c9f43f;font-size:13px}
.row{display:flex;align-items:center;justify-content:space-between;gap:10px;padding:9px 0;border-bottom:1px solid #20291a;font-size:13px}
.row:last-child{border-bottom:0;padding-bottom:0}
.row small{display:block;color:#93a086;font-size:11px}
.plus{color:#c9f43f;font-weight:700}
.minus{color:#f1f5e8;font-weight:700}
input{
  width:100%;border-radius:12px;border:1px solid #2a351f;background:#0c1209;color:#f1f5e8;
  padding:11px 12px;font:inherit;
}
input:focus{outline:2px solid rgba(201,244,63,.45);border-color:#c9f43f}
.note{margin:0;color:#93a086;font-size:11.5px}
"""


def _html(title: str, body: str) -> str:
    return (
        "<!doctype html>\n"
        '<html lang="en">\n<head>\n<meta charset="utf-8">\n'
        '<meta name="viewport" content="width=device-width,initial-scale=1">\n'
        f"<title>{title}</title>\n"
        '<link rel="stylesheet" href="style.css">\n</head>\n<body>\n'
        '<main class="phone">\n'
        '<div class="demo-banner"><span>Demo app · No real money</span><span>Sandboxed sample</span></div>\n'
        f"{body}\n</main>\n"
        '<script src="app.js" defer></script>\n</body>\n</html>\n'
    )


MOBILE_BANKING_HTML = _html(
    "Demo Mobile Banking",
    """
<header class="top">
  <div class="brand">
    <div class="mark">DB</div>
    <div><strong>Demo Mobile Banking</strong><small>Sample workspace app</small></div>
  </div>
  <span class="chip lime">Demo</span>
</header>

<section class="card">
  <div class="eyebrow">Demo balance</div>
  <h1>Hello, Demo User</h1>
  <div class="big">&#2547; 24,600.00</div>
  <div class="muted">Fake funds for display only. Not a real account.</div>
  <div class="chips">
    <span class="chip lime">+12.4% demo</span>
    <span class="chip">No real money</span>
  </div>
</section>

<section class="card">
  <h2>Quick actions</h2>
  <div class="actions">
    <button type="button" class="action" data-action="Send"><b>&#8599;</b>Send</button>
    <button type="button" class="action" data-action="Request"><b>&#8600;</b>Request</button>
    <button type="button" class="action" data-action="Cards"><b>&#9634;</b>Cards</button>
    <button type="button" class="action" data-action="More"><b>&#8942;</b>More</button>
  </div>
  <p class="note" id="action-note" aria-live="polite">Choose a sample action to see the demo message.</p>
</section>

<section class="card">
  <h2>Sample transactions</h2>
  <div class="row"><div>Demo Coffee Shop<small>Today, 09:12</small></div><div class="minus">-&#2547; 320</div></div>
  <div class="row"><div>Demo Salary<small>Yesterday</small></div><div class="plus">+&#2547; 18,000</div></div>
  <div class="row"><div>Demo Utility Bill<small>20 Dec</small></div><div class="minus">-&#2547; 1,450</div></div>
  <div class="row"><div>Demo Transfer<small>19 Dec</small></div><div class="minus">-&#2547; 2,000</div></div>
</section>
""",
)

MOBILE_BANKING_JS = """
const note = document.getElementById("action-note");
document.querySelectorAll(".action").forEach((button) => {
  button.addEventListener("click", () => {
    if (note) {
      note.textContent = "Demo only: " + button.dataset.action + " is not connected to any bank or account.";
    }
  });
});
"""

TRANSFER_DESK_HTML = _html(
    "Demo Transfer Desk",
    """
<header class="top">
  <div class="brand">
    <div class="mark">DB</div>
    <div><strong>Demo Transfer Desk</strong><small>Sample workspace app</small></div>
  </div>
  <span class="chip lime">Demo</span>
</header>

<section class="card">
  <div class="eyebrow">Demo transfer</div>
  <h1>Send demo money</h1>
  <p class="note">This screen is a sample. It never moves real money.</p>
  <div style="margin-top:12px">
    <label class="muted" for="amount">Amount in BDT (demo)</label>
    <input id="amount" inputmode="decimal" value="1000" aria-label="Demo amount">
  </div>
  <div class="chips">
    <span class="chip lime">Rate: 1.00 demo</span>
    <span class="chip">Fee 1% demo</span>
  </div>
</section>

<section class="card">
  <h2>Demo keypad</h2>
  <div class="actions" id="keypad" style="grid-template-columns:repeat(3,1fr)">
    <button type="button" class="action" data-key="1">1</button>
    <button type="button" class="action" data-key="2">2</button>
    <button type="button" class="action" data-key="3">3</button>
    <button type="button" class="action" data-key="4">4</button>
    <button type="button" class="action" data-key="5">5</button>
    <button type="button" class="action" data-key="6">6</button>
    <button type="button" class="action" data-key="7">7</button>
    <button type="button" class="action" data-key="8">8</button>
    <button type="button" class="action" data-key="9">9</button>
    <button type="button" class="action" data-key="0">0</button>
    <button type="button" class="action" data-key=".">.</button>
    <button type="button" class="action" data-key="back">&#9003;</button>
  </div>
  <p class="note" id="fee-line" style="margin:12px 0">Demo fee: 10.00 BDT</p>
  <button type="button" class="btn" id="send-demo" style="width:100%">Send demo transfer</button>
  <p class="note" id="send-note" aria-live="polite" style="margin-top:10px">No real money moves from this screen.</p>
</section>
""",
)

TRANSFER_DESK_JS = """
const amountInput = document.getElementById("amount");
const feeLine = document.getElementById("fee-line");
const sendNote = document.getElementById("send-note");

function currentAmount() {
  const value = Number((amountInput && amountInput.value) || 0);
  return Number.isFinite(value) && value > 0 ? value : 0;
}

function updateFee() {
  if (feeLine) {
    feeLine.textContent = "Demo fee: " + (currentAmount() * 0.01).toFixed(2) + " BDT";
  }
}

document.querySelectorAll("[data-key]").forEach((button) => {
  button.addEventListener("click", () => {
    if (!amountInput) return;
    const key = button.dataset.key;
    if (key === "back") {
      amountInput.value = amountInput.value.slice(0, -1) || "0";
    } else if (key === "." && amountInput.value.includes(".")) {
      return;
    } else if (amountInput.value === "0" && key !== ".") {
      amountInput.value = key;
    } else {
      amountInput.value += key;
    }
    updateFee();
  });
});

if (amountInput) amountInput.addEventListener("input", updateFee);

const sendButton = document.getElementById("send-demo");
if (sendButton) {
  sendButton.addEventListener("click", () => {
    if (sendNote) {
      sendNote.textContent =
        "Demo only: " + currentAmount().toFixed(2) + " BDT was not sent. No bank was contacted.";
    }
  });
}
updateFee();
"""

SPENDING_INSIGHTS_HTML = _html(
    "Demo Spending Insights",
    """
<header class="top">
  <div class="brand">
    <div class="mark">DB</div>
    <div><strong>Demo Spending Insights</strong><small>Sample workspace app</small></div>
  </div>
  <span class="chip lime">Demo</span>
</header>

<section class="card">
  <div class="eyebrow">Demo total</div>
  <h1 id="total-title">Spending this month</h1>
  <div class="big" id="total-value">&#2547; 67,545.23</div>
  <div class="chips">
    <button type="button" class="btn" id="show-spending">Spending</button>
    <button type="button" class="btn ghost" id="show-income">Income</button>
  </div>
  <p class="note" style="margin-top:10px">All numbers are fake demo data.</p>
</section>

<section class="card">
  <h2>Demo six-month view</h2>
  <div class="bars" aria-label="Sample bar chart">
    <span style="height:38%"></span><span style="height:62%"></span><span style="height:46%"></span>
    <span style="height:82%" class="hi"></span><span style="height:54%"></span><span style="height:70%"></span>
  </div>
  <div class="row"><div>Demo Groceries<small>Sample category</small></div><div class="minus">-&#2547; 18,200</div></div>
  <div class="row"><div>Demo Transport<small>Sample category</small></div><div class="minus">-&#2547; 6,400</div></div>
  <div class="row"><div>Demo Bills<small>Sample category</small></div><div class="minus">-&#2547; 12,750</div></div>
</section>
""",
)

SPENDING_INSIGHTS_JS = """
const totalTitle = document.getElementById("total-title");
const totalValue = document.getElementById("total-value");
const spendingButton = document.getElementById("show-spending");
const incomeButton = document.getElementById("show-income");

function selectView(income) {
  if (totalTitle) totalTitle.textContent = income ? "Income this month" : "Spending this month";
  if (totalValue) totalValue.textContent = income ? "\\u09f3 82,400.00" : "\\u09f3 67,545.23";
  if (spendingButton) spendingButton.className = income ? "btn ghost" : "btn";
  if (incomeButton) incomeButton.className = income ? "btn" : "btn ghost";
}

if (spendingButton) spendingButton.addEventListener("click", () => selectView(false));
if (incomeButton) incomeButton.addEventListener("click", () => selectView(true));
"""

SPENDING_INSIGHTS_CSS = """
.bars{display:flex;align-items:flex-end;gap:8px;height:130px;padding:10px 4px 0;margin-bottom:12px}
.bars span{flex:1;border-radius:999px 999px 6px 6px;background:linear-gradient(180deg,#c9f43f,rgba(201,244,63,.3));min-height:10px}
.bars span.hi{background:linear-gradient(180deg,#e4ff86,#c9f43f);box-shadow:0 0 18px rgba(201,244,63,.28)}
"""


def _files_for(demo_id: str) -> dict[str, bytes]:
    if demo_id == "mobile-banking":
        return {
            "index.html": MOBILE_BANKING_HTML.encode("utf-8"),
            "style.css": (BASE_CSS + "\n.phone{max-width:430px}").encode("utf-8"),
            "app.js": MOBILE_BANKING_JS.encode("utf-8"),
        }
    if demo_id == "transfer-desk":
        return {
            "index.html": TRANSFER_DESK_HTML.encode("utf-8"),
            "style.css": BASE_CSS.encode("utf-8"),
            "app.js": TRANSFER_DESK_JS.encode("utf-8"),
        }
    if demo_id == "spending-insights":
        return {
            "index.html": SPENDING_INSIGHTS_HTML.encode("utf-8"),
            "style.css": (BASE_CSS + SPENDING_INSIGHTS_CSS).encode("utf-8"),
            "app.js": SPENDING_INSIGHTS_JS.encode("utf-8"),
        }
    raise KeyError(demo_id)


def list_demo_apps() -> list[dict[str, str]]:
    return [
        {"id": demo_id, "name": meta["name"], "summary": meta["summary"], "description": meta["description"]}
        for demo_id, meta in DEMO_APPS.items()
    ]


def build_demo_zip(demo_id: str) -> bytes | None:
    """Return a deterministic ZIP for a built-in demo app, or None when unknown."""
    if demo_id not in DEMO_APPS:
        return None
    files = _files_for(demo_id)
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_STORED) as archive:
        for name in ("index.html", "style.css", "app.js"):
            info = zipfile.ZipInfo(name, (2026, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_STORED
            info.external_attr = 0o100644 << 16
            archive.writestr(info, files[name])
    return buffer.getvalue()
