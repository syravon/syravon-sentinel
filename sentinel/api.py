from contextlib import asynccontextmanager
from fastapi import FastAPI, HTTPException
from fastapi.responses import HTMLResponse
from pathlib import Path
from pydantic import BaseModel

from .scanner import scan
from .ai import summarize
from .findings import normalize_findings
from .storage import init_db, save_scan, list_scans, get_scan


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    yield


app = FastAPI(
    title="Syravon Sentinel",
    version="0.2.0",
    lifespan=lifespan
)


class ScanRequest(BaseModel):
    url: str


def run_assessment(url):
    report = scan(url)

    normalized = normalize_findings(
        report.get("findings", []),
        report.get("target", url),
    )

    report["findings"] = normalized
    report["version"] = "0.2.0"

    scan_id = save_scan(report, normalized)
    report["scan_id"] = scan_id

    return report


@app.get("/", response_class=HTMLResponse)
def dashboard():
    html_path = Path(__file__).parent / "static" / "index.html"

    if not html_path.exists():
        raise HTTPException(500, "Dashboard file not found")

    return html_path.read_text(encoding="utf-8")


@app.post("/scan")
def scan_endpoint(body: ScanRequest):
    try:
        return run_assessment(body.url)
    except Exception as e:
        raise HTTPException(400, str(e))


@app.post("/ai-summary")
def ai_summary(body: ScanRequest):
    try:
        report = run_assessment(body.url)
        return {
            "report": report,
            "summary": summarize(report),
        }
    except Exception as e:
        raise HTTPException(400, str(e))


@app.get("/history")
def history_endpoint():
    return list_scans()


@app.get("/history/{scan_id}")
def scan_detail_endpoint(scan_id: int):
    result = get_scan(scan_id)

    if result is None:
        raise HTTPException(404, "Scan not found")

    return result
class FindingStatusRequest(BaseModel):
    status: str


@app.patch("/findings/{finding_id}/status")
def finding_status_endpoint(
    finding_id: str,
    body: FindingStatusRequest
):
    allowed = {"Unverified", "Reviewed", "Resolved", "False Positive"}

    if body.status not in allowed:
        raise HTTPException(
            400,
            "Invalid status. Allowed: Unverified, Reviewed, Resolved, False Positive"
        )

    from .storage import update_finding_status

    updated = update_finding_status(finding_id, body.status)

    if not updated:
        raise HTTPException(404, "Finding not found")

    return {
        "message": "Finding status updated",
        "finding_id": finding_id,
        "status": body.status
    }


@app.get("/report/{scan_id}", response_class=HTMLResponse)
def export_html_report(scan_id: int):
    import html

    data = get_scan(scan_id)

    if data is None:
        raise HTTPException(404, "Scan not found")

    findings = data.get("findings", [])
    target = html.escape(str(data.get("target", "Unknown")))
    status_code = html.escape(str(data.get("status_code", "N/A")))
    raw_created_at = str(data.get("created_at", "N/A"))
    try:
        from datetime import datetime
        parsed_date = datetime.fromisoformat(raw_created_at.replace("Z", "+00:00"))
        created_at = html.escape(parsed_date.strftime("%d %B %Y | %I:%M %p"))
    except (ValueError, TypeError):
        created_at = html.escape(raw_created_at)

    report_id = f"SS-{scan_id:04d}"
    client_name = html.escape(str(data.get("client_name", "") or "").strip())

    counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Info": 0}

    for finding in findings:
        severity = str(finding.get("severity", "Info"))
        if severity in counts:
            counts[severity] += 1

    review_counts = {
        "Unverified": 0,
        "Reviewed": 0,
        "Resolved": 0,
        "False Positive": 0,
    }

    for finding in findings:
        status = str(finding.get("verification_status", "Unverified"))
        if status in review_counts:
            review_counts[status] += 1

    cards = ""

    for finding in findings:
        title = html.escape(str(finding.get("title", "Untitled finding")))
        severity_value = str(finding.get("severity", "Info")).strip()
        severity = html.escape(severity_value)
        severity_class = {
            "Critical": "badge-critical",
            "High": "badge-high",
            "Medium": "badge-medium",
            "Low": "badge-low",
            "Info": "badge-info",
        }.get(severity_value, "badge-info")
        evidence = html.escape(str(finding.get("evidence", "N/A")))
        recommendation = html.escape(str(finding.get("recommendation", "N/A")))
        confidence = html.escape(str(finding.get("confidence", "N/A")))
        review_status = html.escape(str(finding.get("verification_status", "Unverified")))

        cards += f"""
        <section class="finding">
            <h3>{title}
                <span class="badge {severity_class}">{severity}</span>
            </h3>
            <p><strong>Evidence:</strong><br>{evidence}</p>
            <p><strong>Remediation:</strong><br>{recommendation}</p>
            <p><strong>Confidence:</strong> {confidence}</p>
            <p><strong>Review status:</strong> {review_status}</p>
        </section>
        """

    report_html = f"""
    <!DOCTYPE html>
    <html lang="en">
    <head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width,initial-scale=1">
    <title>Syravon Sentinel Assessment Report</title>
    <style>
        body {{
            font-family: Arial, sans-serif;
            background: #0b1120;
            color: #e5e7eb;
            margin: 0;
            padding: 35px;
        }}
        .container {{
            max-width: 1000px;
            margin: auto;
        }}
        header {{
            border-bottom: 2px solid #0e9fa8;
            padding-bottom: 20px;
            margin-bottom: 25px;
        }}

        header.cover {{
            min-height: 75vh;
            display: flex;
            align-items: center;
            justify-content: center;
            text-align: center;
            border-bottom: none;
            margin-bottom: 30px;
            padding: 55px 35px;
            background: linear-gradient(145deg, #08111f, #13253d 60%, #0e3546);
            border-radius: 18px;
            position: relative;
            overflow: hidden;
        }}

        .cover-brand {{
            width: 100%;
            max-width: 850px;
        }}

        .cover-mark {{
            width: 72px;
            height: 72px;
            margin: 0 auto 30px;
            border: 2px solid #22d3ee;
            border-radius: 18px;
            display: flex;
            align-items: center;
            justify-content: center;
            color: #22d3ee;
            font-size: 38px;
            font-weight: bold;
            letter-spacing: 2px;
        }}

        .cover-label {{
            color: #67e8f9;
            font-size: 12px;
            letter-spacing: 5px;
            font-weight: bold;
            margin-bottom: 16px;
        }}

        header.cover h1 {{
            color: #22d3ee;
            font-size: 46px;
            letter-spacing: 5px;
            margin-bottom: 18px;
        }}

        .cover-subtitle {{
            font-size: 24px;
            color: #e5e7eb;
            margin-bottom: 30px;
        }}

        .cover-divider {{
            width: 100px;
            height: 3px;
            margin: 0 auto 35px;
            background: #22d3ee;
            border-radius: 3px;
        }}

        .cover-meta {{
            display: grid;
            grid-template-columns: repeat(2, minmax(0, 1fr));
            gap: 16px;
            margin: 0 auto 35px;
            text-align: left;
            width: 100%;
        }}

        .cover-meta-item {{
            padding: 20px;
            background: rgba(15,23,42,0.72);
            border: 1px solid rgba(34,211,238,0.45);
            border-radius: 12px;
            min-width: 0;
        }}

        .cover-meta-label {{
            display: block;
            color: #67e8f9;
            font-size: 11px;
            font-weight: bold;
            letter-spacing: 1.5px;
            margin-bottom: 12px;
        }}

        .cover-meta-value {{
            display: block;
            color: #ffffff;
            font-size: 15px;
            line-height: 1.6;
            font-weight: bold;
            overflow-wrap: anywhere;
        }}

        @media print {{
            .cover-meta-item {{
                background: #f0f9ff !important;
                border: 1px solid #0891b2 !important;
            }}

            .cover-meta-label {{
                color: #0e7490 !important;
            }}

            .cover-meta-value {{
                color: #111827 !important;
            }}
        }}

        .cover-company {{
            color: #cbd5e1;
            font-size: 16px;
            margin-top: 25px;
        }}

        .cover-confidential {{
            color: #67e8f9;
            font-size: 10px;
            letter-spacing: 3px;
            margin-top: 35px;
        }}

        h1 {{ color: #22d3ee; }}
        h2 {{ color: #67e8f9; }}
        .card, .finding {{
            background: #172238;
            border: 1px solid #263750;
            border-radius: 12px;
            padding: 20px;
            margin-bottom: 18px;
        }}
        .grid {{
            display: grid;
            grid-template-columns: repeat(auto-fit,minmax(140px,1fr));
            gap: 12px;
        }}
        .count {{
            background: #172238;
            border-radius: 10px;
            padding: 15px;
        }}
        .finding h3 {{
            display: flex;
            justify-content: space-between;
            gap: 12px;
        }}
        .badge {{
            display: inline-block;
            border-radius: 8px;
            padding: 5px 10px;
            font-size: 13px;
            font-weight: bold;
            white-space: nowrap;
        }}

        .badge-critical {{
            color: #fecaca;
            background: #7f1d1d;
            border: 1px solid #dc2626;
        }}

        .badge-high {{
            color: #fed7aa;
            background: #7c2d12;
            border: 1px solid #ea580c;
        }}

        .badge-medium {{
            color: #fde68a;
            background: #78350f;
            border: 1px solid #d97706;
        }}

        .badge-low {{
            color: #bfdbfe;
            background: #1e3a8a;
            border: 1px solid #2563eb;
        }}

        .badge-info {{
            color: #e2e8f0;
            background: #334155;
            border: 1px solid #64748b;
        }}
        p {{ line-height: 1.6; }}
        footer {{
            margin-top: 35px;
            color: #94a3b8;
            font-size: 13px;
            border-top: 1px solid #263750;
            padding-top: 15px;
        }}
        @media print {{
            @page {{
                size: A4;
                margin: 18mm 15mm 18mm 15mm;
            }}

            body {{
                background: white !important;
                color: #111827 !important;
                font-family: Arial, sans-serif;
                font-size: 10pt;
                padding: 0 !important;
                margin: 0 !important;
            }}

            .container {{
                max-width: 100% !important;
                margin: 0 !important;
            }}

            header {{
                border-bottom: 2px solid #0891b2;
                padding-bottom: 12px;
                margin-bottom: 20px;
            }}

            header.cover {{
                page-break-after: always;
                break-after: page;
                height: auto;
                min-height: 0;
                display: flex;
                align-items: center;
                justify-content: center;
                text-align: center;
                border-bottom: none;
                margin-bottom: 0;
                padding: 0;
                background: white !important;
            }}

            .cover-brand {{
                width: 100%;
            }}

            header.cover h1 {{
                font-size: 32pt;
                letter-spacing: 2px;
            }}

            header.cover .cover-subtitle {{
                font-size: 18pt;
            }}

            header.cover .cover-company {{
                font-size: 13pt;
                color: #374151;
            }}

            h1 {{
                color: #0e7490 !important;
                font-size: 22pt;
            }}

            h2 {{
                color: #0e7490 !important;
                font-size: 14pt;
            }}

            p {{
                line-height: 1.5;
            }}

            .card, .finding, .count {{
                background: white !important;
                color: #111827 !important;
                border: 1px solid #d1d5db !important;
                border-radius: 6px;
                box-shadow: none !important;
            }}

            .card {{
                page-break-inside: avoid;
                break-inside: avoid;
            }}

            .finding {{
                page-break-inside: avoid;
                break-inside: avoid;
            }}

            .finding h3 {{
                page-break-after: avoid;
                break-after: avoid;
            }}

            .grid {{
                gap: 8px;
            }}

            .badge {{
                font-weight: bold;
                -webkit-print-color-adjust: exact;
                print-color-adjust: exact;
            }}

            .badge-critical {{
                color: #991b1b !important;
                background: #fee2e2 !important;
                border: 1px solid #dc2626 !important;
            }}

            .badge-high {{
                color: #9a3412 !important;
                background: #ffedd5 !important;
                border: 1px solid #ea580c !important;
            }}

            .badge-medium {{
                color: #92400e !important;
                background: #fef3c7 !important;
                border: 1px solid #d97706 !important;
            }}

            .badge-low {{
                color: #1e40af !important;
                background: #dbeafe !important;
                border: 1px solid #2563eb !important;
            }}

            .badge-info {{
                color: #334155 !important;
                background: #e2e8f0 !important;
                border: 1px solid #64748b !important;
            }}

            footer {{
                color: #374151 !important;
                font-size: 9pt;
                border-top: 1px solid #9ca3af;
                margin-top: 25px;
                padding-top: 10px;
            }}

            a {{
                color: #111827 !important;
                text-decoration: none !important;
            }}

            * {{
                -webkit-print-color-adjust: exact;
                print-color-adjust: exact;
            }}
        }}
    </style>
    </head>
    <body>
    <div class="container">

        <header class="cover">
            <div class="cover-brand">
                <div class="cover-mark">S</div>
                <p class="cover-label">CYBERSECURITY ASSESSMENT</p>
                <h1>SYRAVON SENTINEL</h1>
                <p class="cover-subtitle">Security Assessment Report</p>

                <div class="cover-divider"></div>

                <div class="cover-meta">
                    <div class="cover-meta-item">
                        <span class="cover-meta-label">ASSESSMENT TARGET</span>
                        <span class="cover-meta-value">{target}</span>
                    </div>
                    <div class="cover-meta-item">
                        <span class="cover-meta-label">REPORT ID</span>
                        <span class="cover-meta-value">{report_id}</span>
                    </div>
                    <div class="cover-meta-item">
                        <span class="cover-meta-label">CLIENT</span>
                        <span class="cover-meta-value">{client_name or "Not specified"}</span>
                    </div>
                    <div class="cover-meta-item">
                        <span class="cover-meta-label">GENERATED</span>
                        <span class="cover-meta-value">{created_at}</span>
                    </div>
                </div>

                <p class="cover-company">Prepared by <strong>Syravon Cybersecurity</strong></p>
                <p class="cover-confidential">CONFIDENTIAL SECURITY ASSESSMENT</p>
            </div>
        </header>

        <section class="card">
            <h2>Executive Summary</h2>
            <p>
                Syravon Sentinel performed a passive security assessment of
                <strong>{target}</strong>. The assessment recorded
                <strong>{len(findings)} finding(s)</strong> based on the checks
                performed during this scan.
            </p>

            <p>
                Severity distribution: <strong>{counts["Critical"]} Critical</strong>,
                <strong>{counts["High"]} High</strong>,
                <strong>{counts["Medium"]} Medium</strong>,
                <strong>{counts["Low"]} Low</strong>, and
                <strong>{counts["Info"]} Informational</strong>.
            </p>

            <p>
                Review progress: <strong>{review_counts["Reviewed"]} Reviewed</strong>,
                <strong>{review_counts["Resolved"]} Resolved</strong>,
                <strong>{review_counts["False Positive"]} False Positive</strong>,
                and <strong>{review_counts["Unverified"]} Unverified</strong>.
            </p>

            <p>
                This report represents passive assessment observations only.
                Findings should be manually validated, and this assessment
                should not be considered a comprehensive penetration test.
            </p>
        </section>

        <section class="card">
            <h2>Assessment Details</h2>
            <p><strong>Target:</strong> {target}</p>
            <p><strong>HTTP Status:</strong> {status_code}</p>
            <p><strong>Assessment Date:</strong> {created_at}</p>
            <p><strong>Total Findings:</strong> {len(findings)}</p>
        </section>

        <section class="card">
            <h2>Severity Summary</h2>
            <div class="grid">
                <div class="count"><strong>Critical</strong><p>{counts["Critical"]}</p></div>
                <div class="count"><strong>High</strong><p>{counts["High"]}</p></div>
                <div class="count"><strong>Medium</strong><p>{counts["Medium"]}</p></div>
                <div class="count"><strong>Low</strong><p>{counts["Low"]}</p></div>
                <div class="count"><strong>Info</strong><p>{counts["Info"]}</p></div>
            </div>
        </section>

        <section class="card">
            <h2>Review Status Summary</h2>
            <div class="grid">
                <div class="count"><strong>Unverified</strong><p>{review_counts["Unverified"]}</p></div>
                <div class="count"><strong>Reviewed</strong><p>{review_counts["Reviewed"]}</p></div>
                <div class="count"><strong>Resolved</strong><p>{review_counts["Resolved"]}</p></div>
                <div class="count"><strong>False Positive</strong><p>{review_counts["False Positive"]}</p></div>
            </div>
        </section>

        <section>
            <h2>Detailed Findings</h2>
            {cards if cards else "<p>No findings recorded.</p>"}
        </section>

        <footer>
            <p>
            Syravon Sentinel generates passive assessment observations.
            Findings may contain false positives and require manual validation.
            This report is intended for authorized assessments only.
            </p>
            <p>Generated by Syravon Sentinel | Syravon Cybersecurity</p>
        </footer>

    </div>
    </body>
    </html>
    """

    return HTMLResponse(
        content=report_html,
        headers={
            "Content-Disposition": f'attachment; filename="syravon_report_{scan_id}.html"'
        }
    )
