""" Main logic dependency track report generator """

import logging
import os
import secrets
import shutil
import zipfile
from datetime import datetime, timezone

from flask import (
    Flask,
    flash,
    jsonify,
    redirect,
    render_template,
    request,
    send_file,
    url_for,
)
from flask_bootstrap import Bootstrap5

from backend.dependency_graph import get_graph
from backend.history_store import HistoryStore, Snapshot
from backend.projects import get_projects
from backend.reports import create_report
from form import GetReportForm

# Logging setup
logging.basicConfig(
    format="%(asctime)s - [%(levelname)s] [%(name)s] %(message)s"
)
logger = logging.getLogger(__name__)

app = Flask(__name__)
app.config["SECRET_KEY"] = secrets.token_hex(16)
bootstrap = Bootstrap5(app)


# INDEX PAGE
@app.route("/", methods=["GET"])
def index():
    """ Index page """
    form = GetReportForm()
    return render_template("index.html", form=form)


# REPORTS GROUP
def clear_tmp_files():
    """ Remove old files in reports directory """
    logger.info("Clearing temporary files in 'reports/' directory")
    skip_files = {
        "draft.docx",
        "draft.xlsx",
        "history.sqlite3",
        "history.sqlite3-shm",
        "history.sqlite3-wal",
    }
    for filename in os.listdir("reports/"):
        if filename not in skip_files:
            try:
                os.remove(os.path.join("reports/", filename))
                logger.debug(f"Removed file: {filename}")
            except OSError as e:
                logger.warning(f"Failed to remove file {filename}: {e}")
                flash(str(e), "danger")

def create_zip(with_graph=False):
    """ Additional function for create final archive with all materials """
    logger.info("Creating ZIP archive with report files")
    os.chdir("reports/")
    try:
        zipf = zipfile.ZipFile("reports.zip", "w", zipfile.ZIP_DEFLATED)
        for file in ["result.docx", "result.xlsx"]:
            zipf.write(file)
        if os.path.exists("result.html"):
            zipf.write("result.html")
        if with_graph:
            zipf.write("graph.html")
        zipf.close()
        logger.info("ZIP archive created successfully")
        return True
    except Exception as e:
        logger.error(f"Error while creating ZIP: {e}")
        flash(str(e), "danger")
        return False
    finally:
        os.chdir("..")


def _save_html_report(content: str) -> None:
    """Persist generated HTML and optional export copy."""
    report_path = os.path.join("reports", "result.html")
    with open(report_path, "w", encoding="utf-8") as f:
        f.write(content)

    export_dir = os.getenv("DTRG_HTML_EXPORT_DIR", "").strip()
    if export_dir:
        os.makedirs(export_dir, exist_ok=True)
        today_name = datetime.now().strftime("report_%Y%m%d_%H%M%S.html")
        shutil.copy2(report_path, os.path.join(export_dir, today_name))
        shutil.copy2(report_path, os.path.join(export_dir, "latest.html"))


def create_html_report(report_title: str, project_uuid: str, report_metrics: dict, components: dict) -> None:
    """Render HTML report with trend data and write it to reports/result.html."""
    store = HistoryStore()
    trend = store.get_trend_deltas(project_uuid)
    history_points = store.get_last_n(project_uuid, n=7)

    trend_labels = [s.captured_at.strftime("%d.%m") for s in history_points]
    trend_series = {
        "critical": [],
        "high": [],
        "medium": [],
        "low": [],
        "unassigned": [],
    }
    for snap in history_points:
        breakdown = snap.metrics.get("vulnerability_breakdown", {})
        for key in trend_series:
            trend_series[key].append(int(breakdown.get(key, 0)))

    vuln_components = [v for v in components.values() if v.get("vulnerabilities")]
    top_risky = sorted(
        vuln_components,
        key=lambda item: (int(item.get("severity_level", 0)), len(item.get("vulnerabilities", []))),
        reverse=True,
    )[:20]

    html = render_template(
        "report.html",
        report_title=report_title,
        generated_at=datetime.now().strftime("%d.%m.%Y %H:%M"),
        metrics=report_metrics,
        trend=trend,
        trend_labels=trend_labels,
        trend_series=trend_series,
        top_risky=top_risky,
    )
    _save_html_report(html)

@app.route("/reports/get_report", methods=["POST"])
def get_report():
    """ API Endpoint /reports/get_report """
    logger.info("Received request to generate report")
    clear_tmp_files()
    data = request.form.to_dict(flat=False)
    if logger.isEnabledFor(logging.DEBUG):
        sanitized = dict(data)
        if "token" in sanitized:
            sanitized["token"] = ["***"]
        logger.debug("Form data received (sanitized): %s", sanitized)
    report, components, report_metrics = create_report(data)
    if isinstance(report, str):
        # Store snapshot for trends (best-effort; report generation should still succeed)
        project_uuid = ""
        try:
            project_uuid = data.get("project")[0].split("(")[1].split(")")[0]
            store = HistoryStore()
            store.insert_snapshot(
                Snapshot(
                    project_uuid=project_uuid,
                    captured_at=datetime.now(timezone.utc),
                    metrics=report_metrics,
                )
            )
        except Exception as e:
            logger.warning("Failed to store history snapshot: %s", e)
        if project_uuid:
            try:
                create_html_report(report, project_uuid, report_metrics, components)
            except Exception as e:
                logger.warning("Failed to build HTML report: %s", e)
    with_graph = create_graph(components) if components else False
    if isinstance(report, str) and create_zip(with_graph):
        logger.info("Report generation successful. Sending ZIP file")
        return send_file("reports/reports.zip", as_attachment=True, download_name=f"{report}.zip")
    else:
        logger.error(f"Report generation failed: {report}")
        flash(str(report), "danger")
        return redirect(url_for("index"))


# PROJECTS GROUP
@app.route("/projects/get_all", methods=["POST"])
def get_all_projects():
    """ API Endpoint /projects/get_all """
    logger.info("Received request to fetch all projects")
    data = request.form.to_dict(flat=False)
    try:
        url = data.get("url")[0] if not os.getenv("DTRG_URL") else os.getenv("DTRG_URL")
        token = data.get("token")[0] if not os.getenv("DTRG_TOKEN") else os.getenv("DTRG_TOKEN")
        logger.debug(f"Fetching projects from: {url}")
        return get_projects(url, token)
    except (ValueError, ConnectionError, IndexError) as e:
        logger.error(f"Error fetching projects: {e}")
        flash(f"An internal error has occurred. {str(e)}", "danger")
        return jsonify(error_msg=f"An internal error has occurred. {str(e)}"), 400


@app.route("/reports/latest/html", methods=["GET"])
def get_latest_html_report():
    """Return last generated HTML report for browser view."""
    path = os.path.join("reports", "result.html")
    if not os.path.exists(path):
        return jsonify(error_msg="No HTML report generated yet"), 404
    return send_file(path, mimetype="text/html")


@app.route("/health", methods=["GET"])
def health():
    """Basic health endpoint for monitoring."""
    checks = {"reports_dir": os.path.isdir("reports")}
    status_code = 200 if all(checks.values()) else 503
    return jsonify(status="ok" if status_code == 200 else "degraded", checks=checks), status_code


# GRAPH GROUP
def create_graph(components):
    """ Additional function for create graph in backend """
    logger.info("Generating graph from components")
    graph = get_graph(components)
    if graph:
        with open ("reports/graph.html", "w", encoding="utf-8") as f:
            f.write(
                f"""<html>
                <head><link rel="stylesheet" href="resource://content-accessible/plaintext.css">
                <style>
                    pre {{
                        line-height: 1.4;
                    }}
                    .pkg {{
                    color: #333;
                    }}
                    .vuln {{
                    font-weight: bold;
                    }}
                    .vuln-critical {{
                    color: #b30000;
                    }}
                    .vuln-high {{
                    color: #d9534f;
                    }}
                    .vuln-medium {{
                    color: #f0ad4e;
                    }}
                    .vuln-low {{
                    color: #5bc0de;
                    }}
                </style>
                </head><body><pre>{graph}</pre></body>
                </html>""")
        logger.info("Graph HTML saved successfully")
        return True
    logger.warning("Graph data was empty; skipping HTML generation")
    return False


if __name__ == "__main__":
    debug_mode = os.getenv("DTRG_DEBUG", "False").lower() in ["true", "1", "t"]
    port = int(os.getenv("DTRG_PORT", "5000"))

    # Set logging level based on debug mode
    log_level = logging.DEBUG if debug_mode else logging.INFO
    logging.getLogger().setLevel(log_level)
    logger.info(f"Starting app on port {port} with debug={debug_mode}")

    app.run(host="0.0.0.0", port=port, debug=debug_mode)
