"""Security posture report, rendered to a standalone HTML file."""
import html
import os
from datetime import datetime

from .branding import PRODUCT_NAME
from .config import settings
from .scanners import CHECKS_BY_ID

SEVERITY_ORDER = ["critical", "high", "medium", "low"]
COLORS = {"critical": "#dc2626", "high": "#ea580c", "medium": "#d97706", "low": "#2563eb"}


def _esc(value):
    return html.escape(str(value if value is not None else ""))


def build_report(account, scan, findings, generated_by):
    counts = {sev: len([f for f in findings if f["severity"] == sev and f["status"] == "open"]) for sev in SEVERITY_ORDER}
    open_findings = [f for f in findings if f["status"] == "open"]
    by_check = {}
    for f in open_findings:
        by_check.setdefault(f["check_id"], []).append(f)

    checks = scan.checks_run or []
    passed = len([c for c in checks if c["status"] == "pass"])
    failed = len([c for c in checks if c["status"] == "fail"])
    errored = len([c for c in checks if c["status"] == "error"])
    score = scan.score if scan.score is not None else 0
    grade = "Good" if score >= 80 else "Needs work" if score >= 55 else "At risk"

    rows = []
    for check in checks:
        rows.append(
            f"""<tr>
      <td>{_esc(check['name'])}</td>
      <td class="num">{_esc(check.get('findings', 0))}</td>
      <td><span class="pill {_esc(check['status'])}">{_esc(check['status'])}</span></td>
    </tr>"""
        )

    detail_blocks = []
    for f in sorted(open_findings, key=lambda x: SEVERITY_ORDER.index(x["severity"])):
        detail_blocks.append(
            f"""<div class="finding">
      <div class="finding-head">
        <span class="sev" style="background:{COLORS[f['severity']]}">{_esc(f['severity'])}</span>
        <strong>{_esc(f['title'])}</strong>
      </div>
      <div class="meta">{_esc(f['resource_type'])} &middot; {_esc(f['resource_id'])} &middot; {_esc(f['region'] or 'global')}</div>
      <p>{_esc(f['description'])}</p>
      <p class="fix"><strong>Fix:</strong> {_esc(f['remediation'])}</p>
    </div>"""
        )

    sample_banner = ""
    if account.is_demo:
        sample_banner = (
            '<div class="sample">SAMPLE DATA. This report was generated from the demo workspace, '
            "not from a real AWS account. Connect an account with read-only keys to scan your own environment.</div>"
        )

    generated = datetime.utcnow().strftime("%d %B %Y, %H:%M UTC")
    body = f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<title>{_esc(PRODUCT_NAME)} posture report - {_esc(account.name)}</title>
<style>
  :root {{ color-scheme: light; }}
  * {{ box-sizing: border-box; }}
  body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif;
         margin: 0; padding: 48px; color: #0f172a; background: #fff; line-height: 1.5; }}
  .wrap {{ max-width: 900px; margin: 0 auto; }}
  header {{ display: flex; justify-content: space-between; align-items: flex-start; border-bottom: 2px solid #0f172a; padding-bottom: 16px; }}
  h1 {{ font-size: 26px; margin: 0 0 4px; }}
  .sub {{ color: #64748b; font-size: 13px; }}
  .scorebox {{ text-align: right; }}
  .score {{ font-size: 52px; font-weight: 700; line-height: 1; }}
  .grade {{ font-size: 13px; color: #64748b; }}
  .sample {{ background: #fef3c7; border: 1px solid #f59e0b; color: #78350f; padding: 12px 16px; border-radius: 8px; margin: 20px 0; font-size: 13px; font-weight: 600; }}
  h2 {{ font-size: 17px; margin: 32px 0 12px; text-transform: uppercase; letter-spacing: .06em; color: #334155; }}
  .cards {{ display: flex; gap: 12px; }}
  .card {{ flex: 1; border: 1px solid #e2e8f0; border-radius: 10px; padding: 14px 16px; }}
  .card .n {{ font-size: 28px; font-weight: 700; }}
  .card .l {{ font-size: 12px; color: #64748b; text-transform: uppercase; letter-spacing: .05em; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
  th, td {{ text-align: left; padding: 9px 10px; border-bottom: 1px solid #e2e8f0; }}
  th {{ background: #f8fafc; font-size: 12px; text-transform: uppercase; letter-spacing: .04em; color: #475569; }}
  td.num {{ text-align: right; font-variant-numeric: tabular-nums; }}
  .pill {{ padding: 2px 8px; border-radius: 999px; font-size: 11px; text-transform: uppercase; font-weight: 600; }}
  .pill.pass {{ background: #dcfce7; color: #166534; }}
  .pill.fail {{ background: #fee2e2; color: #991b1b; }}
  .pill.error {{ background: #f1f5f9; color: #475569; }}
  .finding {{ border: 1px solid #e2e8f0; border-radius: 10px; padding: 14px 16px; margin-bottom: 10px; page-break-inside: avoid; }}
  .finding-head {{ display: flex; gap: 10px; align-items: center; font-size: 14px; }}
  .sev {{ color: #fff; font-size: 10px; text-transform: uppercase; letter-spacing: .06em; padding: 3px 8px; border-radius: 4px; font-weight: 700; }}
  .meta {{ font-size: 12px; color: #64748b; margin: 6px 0; word-break: break-all; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }}
  .finding p {{ font-size: 13px; margin: 6px 0 0; }}
  .fix {{ color: #0f766e; }}
  footer {{ margin-top: 40px; padding-top: 14px; border-top: 1px solid #e2e8f0; font-size: 12px; color: #64748b; }}
  @media print {{ body {{ padding: 0; }} }}
</style></head>
<body><div class="wrap">
  <header>
    <div>
      <h1>{_esc(PRODUCT_NAME)} security posture report</h1>
      <div class="sub">{_esc(account.name)} &middot; AWS account {_esc(account.account_number or 'not reported')} &middot; scan {_esc(scan.id)}</div>
      <div class="sub">Generated {_esc(generated)} by {_esc(generated_by)}</div>
    </div>
    <div class="scorebox">
      <div class="score">{score}</div>
      <div class="grade">/ 100 &middot; {_esc(grade)}</div>
    </div>
  </header>
  {sample_banner}
  <h2>Summary</h2>
  <div class="cards">
    {''.join(f'<div class="card"><div class="n" style="color:{COLORS[sev]}">{counts[sev]}</div><div class="l">{sev}</div></div>' for sev in SEVERITY_ORDER)}
    <div class="card"><div class="n">{_esc(len(open_findings))}</div><div class="l">open findings</div></div>
  </div>
  <p class="sub" style="margin-top:12px">{_esc(passed)} checks passed, {_esc(failed)} failed, {_esc(errored)} could not run, across {_esc(scan.resources_scanned or 0)} resources.</p>

  <h2>Check results</h2>
  <table><thead><tr><th>Check</th><th class="num">Findings</th><th>Status</th></tr></thead>
  <tbody>{''.join(rows)}</tbody></table>

  <h2>Findings and remediation</h2>
  {''.join(detail_blocks) if detail_blocks else '<p>No open findings on this scan.</p>'}

  <footer>
    {_esc(PRODUCT_NAME)} &middot; report {_esc('')} generated from scan {_esc(scan.id)}. Findings reflect the state of the account at scan time.
  </footer>
</div></body></html>"""

    os.makedirs(settings.REPORTS_DIR, exist_ok=True)
    path = os.path.join(settings.REPORTS_DIR, f"posture-report-{account.id}-{datetime.utcnow().strftime('%Y%m%d%H%M%S')}.html")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(body)
    return {
        "path": path,
        "summary": {
            "score": score,
            "grade": grade,
            "counts": counts,
            "open_findings": len(open_findings),
            "checks_passed": passed,
            "checks_failed": failed,
            "checks_errored": errored,
            "top_checks": sorted(
                [{"check_id": k, "findings": len(v), "name": CHECKS_BY_ID[k]["name"]} for k, v in by_check.items()],
                key=lambda x: -x["findings"],
            )[:5],
        },
    }
