#!/usr/bin/env python3
"""
Motor de Avaliação de Security Gates — Parte II DevSecOps (SSA 2026/2027)
Lê os relatórios JSON/XML das ferramentas do pipeline, aplica a política definida
em policy.json (e opcionalmente risk-acceptance.json), gera um relatório consolidado
(HTML + JSON) e devolve o código de saída para o Jenkins:
  - 0 : PASS (SUCCESS)
  - 2 : UNSTABLE (requer análise / aceitação de risco)
  - 1 : FAIL (bloqueia o pipeline)
"""

import argparse
import datetime
import html
import json
import os
import sys
import xml.etree.ElementTree as ET
from pathlib import Path


def load_json_safe(path: Path, default):
    if not path.exists() or path.stat().st_size == 0:
        return default
    try:
        with path.open("r", encoding="utf-8") as f:
            return json.load(f)
    except Exception as exc:
        print(f"[AVISO] Não foi possível ler {path.name}: {exc}")
        return default


def load_active_acceptances(path: Path, mode: str):
    if mode != "risk-acceptance" or not path.exists():
        return [], []
    data = load_json_safe(path, {"acceptances": []})
    today = datetime.date.today()
    active = []
    expired = []
    for item in data.get("acceptances", []):
        exp_str = item.get("expires_on", "1970-01-01")
        try:
            exp_date = datetime.date.fromisoformat(exp_str)
        except ValueError:
            exp_date = datetime.date(1970, 1, 1)
        if exp_date >= today:
            active.append(item)
        else:
            expired.append(item)
    return active, expired


def is_accepted(tool: str, rule_id: str, target_file: str, active_acceptances: list):
    for acc in active_acceptances:
        if acc.get("tool") != tool:
            continue
        acc_rule = acc.get("rule_id", "")
        acc_file = acc.get("file_contains", "")
        rule_match = (acc_rule == "*" or acc_rule in str(rule_id))
        file_match = (not acc_file or acc_file in str(target_file))
        if rule_match and file_match:
            return acc
    return None


def parse_junit(reports_dir: Path):
    junit_path = reports_dir / "junit-tests.xml"
    exit_path = reports_dir / "pytest-exit-code.txt"
    if not junit_path.exists():
        return {"executed": False, "tests": 0, "failures": 0, "errors": 0, "skipped": 0}
    try:
        tree = ET.parse(junit_path)
        root = tree.getroot()
        suites = [root] if root.tag == "testsuite" else list(root.findall("testsuite"))
        tests = sum(int(s.attrib.get("tests", 0)) for s in suites)
        failures = sum(int(s.attrib.get("failures", 0)) for s in suites)
        errors = sum(int(s.attrib.get("errors", 0)) for s in suites)
        skipped = sum(int(s.attrib.get("skipped", 0)) for s in suites)
        if exit_path.exists():
            rc = exit_path.read_text(encoding="utf-8").strip()
            if rc != "0" and failures == 0 and errors == 0:
                errors = 1
        return {
            "executed": True,
            "tests": tests,
            "failures": failures,
            "errors": errors,
            "skipped": skipped,
        }
    except Exception as exc:
        print(f"[AVISO] Erro ao analisar junit-tests.xml: {exc}")
        return {"executed": True, "tests": 0, "failures": 0, "errors": 1, "skipped": 0}


def parse_gitleaks(reports_dir: Path, acceptances: list):
    raw = load_json_safe(reports_dir / "gitleaks.json", [])
    if not isinstance(raw, list):
        raw = []
    findings = []
    accepted = []
    for item in raw:
        rule_id = item.get("RuleID", "unknown")
        file_path = item.get("File", "")
        line = item.get("StartLine", 0)
        desc = item.get("Description", "")
        entry = {
            "tool": "gitleaks",
            "severity": "CRITICAL",
            "rule_id": rule_id,
            "location": f"{file_path}:{line}",
            "message": desc,
        }
        acc = is_accepted("gitleaks", rule_id, file_path, acceptances)
        if acc:
            entry["acceptance_id"] = acc["id"]
            entry["justification"] = acc["justification"]
            accepted.append(entry)
        else:
            findings.append(entry)
    return findings, accepted


def parse_bandit(reports_dir: Path, acceptances: list):
    raw = load_json_safe(reports_dir / "bandit.json", {})
    findings = []
    accepted = []
    for item in raw.get("results", []):
        sev = item.get("issue_severity", "LOW").upper()
        rule_id = item.get("test_id", "unknown")
        file_path = item.get("filename", "")
        line = item.get("line_number", 0)
        msg = item.get("issue_text", "")
        entry = {
            "tool": "bandit",
            "severity": sev,
            "rule_id": f"{rule_id} ({item.get('test_name', '')})",
            "location": f"{file_path}:{line}",
            "message": msg,
        }
        acc = is_accepted("bandit", rule_id, file_path, acceptances)
        if acc:
            entry["acceptance_id"] = acc["id"]
            entry["justification"] = acc["justification"]
            accepted.append(entry)
        else:
            findings.append(entry)
    return findings, accepted


def parse_semgrep(reports_dir: Path, acceptances: list):
    raw = load_json_safe(reports_dir / "semgrep.json", {})
    findings = []
    accepted = []
    for item in raw.get("results", []):
        extra = item.get("extra", {})
        sev = extra.get("severity", "INFO").upper()
        rule_id = item.get("check_id", "unknown")
        file_path = item.get("path", "")
        line = item.get("start", {}).get("line", 0)
        msg = extra.get("message", "")
        entry = {
            "tool": "semgrep",
            "severity": sev,
            "rule_id": rule_id,
            "location": f"{file_path}:{line}",
            "message": msg,
        }
        acc = is_accepted("semgrep", rule_id, file_path, acceptances)
        if acc:
            entry["acceptance_id"] = acc["id"]
            entry["justification"] = acc["justification"]
            accepted.append(entry)
        else:
            findings.append(entry)
    return findings, accepted


def parse_trivy_vulns(reports_dir: Path, filename: str, tool_name: str, acceptances: list):
    path = reports_dir / filename
    if not path.exists():
        return None, []
    raw = load_json_safe(path, {})
    findings = []
    accepted = []
    for res in raw.get("Results", []) or []:
        target = res.get("Target", "")
        for vuln in res.get("Vulnerabilities", []) or []:
            sev = vuln.get("Severity", "UNKNOWN").upper()
            cve = vuln.get("VulnerabilityID", "unknown")
            pkg = vuln.get("PkgName", "")
            installed = vuln.get("InstalledVersion", "")
            fixed = vuln.get("FixedVersion", "sem correção")
            title = vuln.get("Title", "") or vuln.get("Description", "")[:120]
            entry = {
                "tool": tool_name,
                "severity": sev,
                "rule_id": cve,
                "location": f"{target} ({pkg}@{installed})",
                "message": f"{title} [Fix: {fixed}]",
            }
            acc = is_accepted(tool_name, cve, f"{target} {pkg}", acceptances)
            if acc:
                entry["acceptance_id"] = acc["id"]
                entry["justification"] = acc["justification"]
                accepted.append(entry)
            else:
                findings.append(entry)
    return findings, accepted


def parse_iac(reports_dir: Path, acceptances: list):
    findings = []
    accepted = []

    # Hadolint
    hl_raw = load_json_safe(reports_dir / "hadolint.json", [])
    if isinstance(hl_raw, list):
        level_map = {"error": "CRITICAL", "warning": "HIGH", "info": "MEDIUM", "style": "LOW"}
        for item in hl_raw:
            sev = level_map.get(item.get("level", "info").lower(), "LOW")
            code = item.get("code", "unknown")
            file_path = item.get("file", "Dockerfile")
            line = item.get("line", 0)
            entry = {
                "tool": "hadolint",
                "severity": sev,
                "rule_id": code,
                "location": f"{file_path}:{line}",
                "message": item.get("message", ""),
            }
            acc = is_accepted("iac_dockerfile", code, file_path, acceptances)
            if acc:
                entry["acceptance_id"] = acc["id"]
                entry["justification"] = acc["justification"]
                accepted.append(entry)
            else:
                findings.append(entry)

    # Trivy Config
    tc_raw = load_json_safe(reports_dir / "trivy-config.json", {})
    for res in tc_raw.get("Results", []) or []:
        target = res.get("Target", "")
        for mis in res.get("Misconfigurations", []) or []:
            if mis.get("Status") != "FAIL":
                continue
            sev = mis.get("Severity", "LOW").upper()
            rule_id = mis.get("ID", "unknown")
            entry = {
                "tool": "trivy-config",
                "severity": sev,
                "rule_id": rule_id,
                "location": target,
                "message": mis.get("Title", ""),
            }
            acc = is_accepted("iac_dockerfile", rule_id, target, acceptances)
            if acc:
                entry["acceptance_id"] = acc["id"]
                entry["justification"] = acc["justification"]
                accepted.append(entry)
            else:
                findings.append(entry)

    return findings, accepted


def count_by_sev(findings: list):
    counts = {"CRITICAL": 0, "HIGH": 0, "ERROR": 0, "MEDIUM": 0, "WARNING": 0, "LOW": 0, "INFO": 0}
    for f in findings:
        s = f["severity"].upper()
        counts[s] = counts.get(s, 0) + 1
    return counts


def evaluate_all(reports_dir: Path, policy: dict, acceptances: list, expired: list, mode: str):
    gates_cfg = policy["gates"]
    gate_results = []
    all_findings = []
    all_accepted = []

    # 1. Unit Tests
    junit = parse_junit(reports_dir)
    if not junit["executed"]:
        ut_status = "SKIPPED"
        ut_detail = "Testes unitários desativados nos parâmetros."
    else:
        total_err = junit["failures"] + junit["errors"]
        if total_err > gates_cfg["unit_tests"]["fail_on_failures_gt"]:
            ut_status = "FAIL"
        else:
            ut_status = "PASS"
        ut_detail = f"{junit['tests']} executados | {junit['failures']} falhas | {junit['errors']} erros | {junit['skipped']} ignorados"
    gate_results.append({"gate": "Unit Tests (pytest)", "status": ut_status, "detail": ut_detail, "accepted": 0})

    # 2. Gitleaks
    gl_f, gl_a = parse_gitleaks(reports_dir, acceptances)
    all_findings.extend(gl_f)
    all_accepted.extend(gl_a)
    if len(gl_f) > gates_cfg["gitleaks"]["fail_on_findings_gt"]:
        gl_status = "FAIL"
    elif len(gl_a) > 0:
        gl_status = "UNSTABLE"
    else:
        gl_status = "PASS"
    gate_results.append({
        "gate": "Secret Scanning (Gitleaks)",
        "status": gl_status,
        "detail": f"{len(gl_f)} segredo(s) ativo(s)",
        "accepted": len(gl_a),
    })

    # 3. Bandit
    bd_f, bd_a = parse_bandit(reports_dir, acceptances)
    all_findings.extend(bd_f)
    all_accepted.extend(bd_a)
    bd_c = count_by_sev(bd_f)
    if bd_c["HIGH"] > gates_cfg["bandit"]["fail_on_high_gt"]:
        bd_status = "FAIL"
    elif bd_c["MEDIUM"] > gates_cfg["bandit"]["warn_on_medium_gt"] or len(bd_a) > 0:
        bd_status = "UNSTABLE"
    else:
        bd_status = "PASS"
    gate_results.append({
        "gate": "SAST Python (Bandit)",
        "status": bd_status,
        "detail": f"HIGH: {bd_c['HIGH']} | MEDIUM: {bd_c['MEDIUM']} | LOW: {bd_c['LOW']}",
        "accepted": len(bd_a),
    })

    # 4. Semgrep
    sg_f, sg_a = parse_semgrep(reports_dir, acceptances)
    all_findings.extend(sg_f)
    all_accepted.extend(sg_a)
    sg_c = count_by_sev(sg_f)
    if sg_c["ERROR"] > gates_cfg["semgrep"]["fail_on_error_gt"]:
        sg_status = "FAIL"
    elif sg_c["WARNING"] > gates_cfg["semgrep"]["warn_on_warning_gt"] or len(sg_a) > 0:
        sg_status = "UNSTABLE"
    else:
        sg_status = "PASS"
    gate_results.append({
        "gate": "SAST + Regras CR-05 (Semgrep)",
        "status": sg_status,
        "detail": f"ERROR: {sg_c['ERROR']} | WARNING: {sg_c['WARNING']} | INFO: {sg_c['INFO']}",
        "accepted": len(sg_a),
    })

    # 5. Trivy FS (SCA)
    tfs_f, tfs_a = parse_trivy_vulns(reports_dir, "trivy-fs.json", "trivy_fs", acceptances)
    if tfs_f is None:
        gate_results.append({"gate": "SCA Dependências (Trivy fs)", "status": "SKIPPED", "detail": "Relatório não encontrado", "accepted": 0})
    else:
        all_findings.extend(tfs_f)
        all_accepted.extend(tfs_a)
        tfs_c = count_by_sev(tfs_f)
        if tfs_c["CRITICAL"] > gates_cfg["trivy_fs"]["fail_on_critical_gt"]:
            tfs_status = "FAIL"
        elif tfs_c["HIGH"] > gates_cfg["trivy_fs"]["warn_on_high_gt"] or len(tfs_a) > 0:
            tfs_status = "UNSTABLE"
        else:
            tfs_status = "PASS"
        gate_results.append({
            "gate": "SCA Dependências (Trivy fs)",
            "status": tfs_status,
            "detail": f"CRITICAL: {tfs_c['CRITICAL']} | HIGH: {tfs_c['HIGH']} | MEDIUM: {tfs_c['MEDIUM']} | LOW: {tfs_c['LOW']}",
            "accepted": len(tfs_a),
        })

    # 6. IaC / Dockerfile
    iac_f, iac_a = parse_iac(reports_dir, acceptances)
    all_findings.extend(iac_f)
    all_accepted.extend(iac_a)
    iac_c = count_by_sev(iac_f)
    if iac_c["CRITICAL"] > gates_cfg["iac_dockerfile"]["fail_on_critical_gt"]:
        iac_status = "FAIL"
    elif iac_c["HIGH"] > gates_cfg["iac_dockerfile"]["warn_on_high_gt"] or len(iac_a) > 0:
        iac_status = "UNSTABLE"
    else:
        iac_status = "PASS"
    gate_results.append({
        "gate": "IaC & Dockerfile (Hadolint + Trivy)",
        "status": iac_status,
        "detail": f"CRIT/ERR: {iac_c['CRITICAL']} | HIGH/WARN: {iac_c['HIGH']} | MED/INFO: {iac_c['MEDIUM']} | LOW: {iac_c['LOW']}",
        "accepted": len(iac_a),
    })

    # 7. Trivy Image
    tim_f, tim_a = parse_trivy_vulns(reports_dir, "trivy-image.json", "trivy_image", acceptances)
    if tim_f is None:
        gate_results.append({"gate": "Container Scan (Trivy image)", "status": "SKIPPED", "detail": "Build/scan Docker desativado nos parâmetros.", "accepted": 0})
    else:
        all_findings.extend(tim_f)
        all_accepted.extend(tim_a)
        tim_c = count_by_sev(tim_f)
        if tim_c["CRITICAL"] > gates_cfg["trivy_image"]["fail_on_critical_gt"]:
            tim_status = "FAIL"
        elif tim_c["HIGH"] > gates_cfg["trivy_image"]["warn_on_high_gt"] or len(tim_a) > 0:
            tim_status = "UNSTABLE"
        else:
            tim_status = "PASS"
        gate_results.append({
            "gate": "Container Scan (Trivy image)",
            "status": tim_status,
            "detail": f"CRITICAL: {tim_c['CRITICAL']} | HIGH: {tim_c['HIGH']} | MEDIUM: {tim_c['MEDIUM']} | LOW: {tim_c['LOW']}",
            "accepted": len(tim_a),
        })

    # Overall decision
    statuses = [g["status"] for g in gate_results]
    if "FAIL" in statuses:
        overall = "FAIL"
        exit_code = 1
    elif "UNSTABLE" in statuses:
        overall = "UNSTABLE"
        exit_code = 2
    else:
        overall = "PASS"
        exit_code = 0

    return {
        "generated_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "gate_mode": mode,
        "overall_status": overall,
        "exit_code": exit_code,
        "expired_acceptances": [e.get("id") for e in expired],
        "gates": gate_results,
        "active_findings_count": len(all_findings),
        "accepted_findings_count": len(all_accepted),
        "active_findings": all_findings,
        "accepted_findings": all_accepted,
    }


def render_html(decision: dict, out_path: Path):
    badge_colors = {
        "PASS": "#16a34a",
        "UNSTABLE": "#d97706",
        "FAIL": "#dc2626",
        "SKIPPED": "#64748b",
    }
    overall = decision["overall_status"]
    overall_color = badge_colors.get(overall, "#334155")

    gate_rows = []
    for g in decision["gates"]:
        c = badge_colors.get(g["status"], "#334155")
        gate_rows.append(
            f"<tr>"
            f"<td><strong>{html.escape(g['gate'])}</strong></td>"
            f"<td><span class='badge' style='background:{c}'>{html.escape(g['status'])}</span></td>"
            f"<td>{html.escape(g['detail'])}</td>"
            f"<td style='text-align:center'>{g['accepted']}</td>"
            f"</tr>"
        )

    sev_order = {"CRITICAL": 0, "ERROR": 1, "HIGH": 2, "WARNING": 3, "MEDIUM": 4, "LOW": 5, "INFO": 6}
    sorted_findings = sorted(
        decision["active_findings"],
        key=lambda x: sev_order.get(x["severity"].upper(), 99),
    )

    finding_rows = []
    for f in sorted_findings[:150]:
        sev = f["severity"].upper()
        sc = "#dc2626" if sev in ("CRITICAL", "ERROR") else ("#d97706" if sev in ("HIGH", "WARNING") else "#2563eb")
        finding_rows.append(
            f"<tr>"
            f"<td>{html.escape(f['tool'])}</td>"
            f"<td><span class='badge' style='background:{sc}'>{html.escape(sev)}</span></td>"
            f"<td><code>{html.escape(str(f['rule_id']))}</code></td>"
            f"<td><code>{html.escape(str(f['location']))}</code></td>"
            f"<td>{html.escape(str(f['message']))}</td>"
            f"</tr>"
        )

    acc_rows = []
    for a in decision["accepted_findings"]:
        acc_rows.append(
            f"<tr>"
            f"<td><strong>{html.escape(a.get('acceptance_id', ''))}</strong></td>"
            f"<td>{html.escape(a['tool'])}</td>"
            f"<td><code>{html.escape(str(a['rule_id']))}</code></td>"
            f"<td><code>{html.escape(str(a['location']))}</code></td>"
            f"<td>{html.escape(a.get('justification', ''))}</td>"
            f"</tr>"
        )

    html_doc = f"""<!DOCTYPE html>
<html lang="pt">
<head>
  <meta charset="utf-8" />
  <title>SSA DevSecOps — Security Summary Report</title>
  <style>
    body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; margin: 28px; color: #1e293b; background: #f8fafc; }}
    .card {{ background: #fff; border: 1px solid #e2e8f0; border-radius: 10px; padding: 20px 24px; margin-bottom: 22px; box-shadow: 0 1px 3px rgba(0,0,0,0.04); }}
    h1 {{ margin: 0 0 6px 0; color: #003b73; font-size: 22px; }}
    h2 {{ margin: 0 0 14px 0; color: #0f172a; font-size: 16px; border-bottom: 2px solid #e2e8f0; padding-bottom: 6px; }}
    .meta {{ color: #475569; font-size: 13px; }}
    .badge {{ display: inline-block; padding: 3px 10px; border-radius: 999px; color: #fff; font-weight: 700; font-size: 11px; letter-spacing: 0.4px; }}
    .banner {{ display: flex; justify-content: space-between; align-items: center; }}
    .big-badge {{ padding: 8px 18px; font-size: 15px; }}
    table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
    th {{ background: #003b73; color: #fff; text-align: left; padding: 9px 10px; }}
    td {{ border-bottom: 1px solid #e2e8f0; padding: 8px 10px; vertical-align: top; }}
    tr:nth-child(even) td {{ background: #f8fafc; }}
    code {{ background: #f1f5f9; padding: 1px 4px; border-radius: 4px; font-size: 12px; word-break: break-all; }}
  </style>
</head>
<body>
  <div class="card banner">
    <div>
      <h1>Relatório Consolidado de Segurança — linkding v1.46.2</h1>
      <div class="meta">
        Modo de Gate: <strong>{html.escape(decision['gate_mode'])}</strong> &nbsp;|&nbsp;
        Gerado em (UTC): {html.escape(decision['generated_at'])} &nbsp;|&nbsp;
        Findings Ativos: <strong>{decision['active_findings_count']}</strong> &nbsp;|&nbsp;
        Exceções Aplicadas: <strong>{decision['accepted_findings_count']}</strong>
      </div>
    </div>
    <span class="badge big-badge" style="background:{overall_color}">DECISÃO: {html.escape(overall)}</span>
  </div>

  <div class="card">
    <h2>1. Estado dos Security Gates</h2>
    <table>
      <thead><tr><th>Controlo / Ferramenta</th><th>Estado</th><th>Resumo dos Resultados</th><th style="text-align:center">Aceites (RA)</th></tr></thead>
      <tbody>{''.join(gate_rows)}</tbody>
    </table>
  </div>

  <div class="card">
    <h2>2. Exceções / Aceitação de Risco Aplicadas ({len(acc_rows)})</h2>
    {'<p class="meta">Nenhuma exceção aplicada neste modo de execução.</p>' if not acc_rows else '<table><thead><tr><th>ID</th><th>Ferramenta</th><th>Regra / CVE</th><th>Localização</th><th>Justificação Técnica</th></tr></thead><tbody>' + ''.join(acc_rows) + '</tbody></table>'}
  </div>

  <div class="card">
    <h2>3. Findings Ativos ({len(sorted_findings)} total{', mostrando top 150 por severidade' if len(sorted_findings) > 150 else ''})</h2>
    {'<p class="meta">Nenhum finding ativo detetado.</p>' if not finding_rows else '<table><thead><tr><th>Ferramenta</th><th>Severidade</th><th>Regra / CVE</th><th>Localização</th><th>Descrição</th></tr></thead><tbody>' + ''.join(finding_rows) + '</tbody></table>'}
  </div>
</body>
</html>
"""
    out_path.write_text(html_doc, encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description="Avalia Security Gates do pipeline DevSecOps")
    parser.add_argument("--reports-dir", required=True)
    parser.add_argument("--policy", required=True)
    parser.add_argument("--risk-acceptance", required=True)
    parser.add_argument("--mode", choices=["strict", "risk-acceptance"], default="strict")
    args = parser.parse_args()

    reports_dir = Path(args.reports_dir)
    policy = load_json_safe(Path(args.policy), {})
    acceptances, expired = load_active_acceptances(Path(args.risk_acceptance), args.mode)

    decision = evaluate_all(reports_dir, policy, acceptances, expired, args.mode)

    # Gravar outputs consolidados
    (reports_dir / "gate-decision.json").write_text(
        json.dumps(decision, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    render_html(decision, reports_dir / "security-summary.html")

    # Resumo legível no console log do Jenkins
    print("\n" + "=" * 78)
    print(f" SECURITY GATES SUMMARY | MODE: {args.mode.upper()} | OVERALL: {decision['overall_status']}")
    print("=" * 78)
    for g in decision["gates"]:
        print(f" - [{g['status']:8s}] {g['gate']:35s} -> {g['detail']} (RA: {g['accepted']})")
    if expired:
        print(f" [AVISO] Exceções expiradas ignoradas: {[e.get('id') for e in expired]}")
    print("=" * 78 + "\n")

    sys.exit(decision["exit_code"])


if __name__ == "__main__":
    main()
