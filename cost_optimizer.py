#!/usr/bin/env python3
"""
Azure Cost Optimizer
---------------------
Scans Azure resources for waste, analyses cost data, and generates
a ranked report with AI recommendations.

Usage:
    python3 cost_optimizer.py              # Run against real Azure subscription
    python3 cost_optimizer.py --mock       # Run with demo data (no Azure needed)
    python3 cost_optimizer.py --mock --preview  # Demo + save HTML only
"""

import os
import re
import json
import smtplib
import argparse
import anthropic
from datetime import datetime, timedelta
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from dotenv import load_dotenv

load_dotenv()

# ─────────────────────────────────────────
# CONFIG
# ─────────────────────────────────────────
CONFIG = {
    "subscription_id": os.getenv("AZURE_SUBSCRIPTION_ID", ""),
    "tenant_id":       os.getenv("AZURE_TENANT_ID", ""),
    "client_id":       os.getenv("AZURE_CLIENT_ID", ""),
    "client_secret":   os.getenv("AZURE_CLIENT_SECRET", ""),
    "email":           os.getenv("EMAIL_RECIPIENT", "jawa.jayant.jj@gmail.com"),
    "email_sender":    os.getenv("EMAIL_SENDER", ""),
    "email_password":  os.getenv("EMAIL_PASSWORD", ""),
}


# ─────────────────────────────────────────
# STEP 1 — RESOURCE SCANNER (REAL)
# ─────────────────────────────────────────
def scan_real(debug=False):
    """Scan a real Azure subscription for wasteful resources."""
    from azure.identity import ClientSecretCredential
    from azure.mgmt.compute import ComputeManagementClient
    from azure.mgmt.network import NetworkManagementClient
    from azure.mgmt.resource import ResourceManagementClient
    from azure.mgmt.monitor import MonitorManagementClient

    cred    = ClientSecretCredential(
        tenant_id=CONFIG["tenant_id"],
        client_id=CONFIG["client_id"],
        client_secret=CONFIG["client_secret"],
    )
    sub_id  = CONFIG["subscription_id"]
    compute = ComputeManagementClient(cred, sub_id)
    network = NetworkManagementClient(cred, sub_id)
    resource= ResourceManagementClient(cred, sub_id)
    monitor = MonitorManagementClient(cred, sub_id)

    findings = []

    # 1. Unattached managed disks
    print("  Scanning disks...")
    for disk in compute.disks.list():
        if disk.disk_state == "Unattached":
            size_gb = disk.disk_size_gb or 0
            est_monthly = round(size_gb * 0.05, 2)  # ~$0.05/GB/month Premium SSD
            findings.append({
                "type":        "Unattached Disk",
                "severity":    "HIGH",
                "resource":    disk.name,
                "rg":          disk.id.split("/")[4],
                "location":    disk.location,
                "detail":      f"{size_gb} GB {disk.sku.name if disk.sku else 'Unknown'} disk sitting idle",
                "est_savings": est_monthly,
                "action":      "Delete or snapshot and delete if no longer needed",
            })

    # 2. Stopped VMs still incurring disk costs
    print("  Scanning VMs...")
    for vm in compute.virtual_machines.list_all():
        rg   = vm.id.split("/")[4]
        inst = compute.virtual_machines.instance_view(rg, vm.name)
        statuses = [s.code for s in (inst.statuses or [])]
        if "PowerState/deallocated" in statuses or "PowerState/stopped" in statuses:
            findings.append({
                "type":        "Stopped VM",
                "severity":    "MEDIUM",
                "resource":    vm.name,
                "rg":          rg,
                "location":    vm.location,
                "detail":      f"VM is stopped/deallocated — still paying for OS disk and any data disks",
                "est_savings": 0,
                "action":      "Delete if no longer needed, or document why it must be retained",
            })

    # 3. Orphaned public IPs
    print("  Scanning public IPs...")
    for pip in network.public_ip_addresses.list_all():
        if pip.ip_configuration is None:
            findings.append({
                "type":        "Orphaned Public IP",
                "severity":    "LOW",
                "resource":    pip.name,
                "rg":          pip.id.split("/")[4],
                "location":    pip.location,
                "detail":      "Static public IP not attached to any resource",
                "est_savings": 3.50,
                "action":      "Delete if not planned for future use — costs ~$3.50/month",
            })

    # 4. Empty resource groups
    print("  Scanning resource groups...")
    for rg in resource.resource_groups.list():
        items = list(resource.resources.list_by_resource_group(rg.name))
        if len(items) == 0:
            findings.append({
                "type":        "Empty Resource Group",
                "severity":    "LOW",
                "resource":    rg.name,
                "rg":          rg.name,
                "location":    rg.location,
                "detail":      "Resource group contains no resources",
                "est_savings": 0,
                "action":      "Delete to keep subscription clean",
            })

    # 5. Old snapshots (>30 days)
    print("  Scanning snapshots...")
    cutoff = datetime.utcnow() - timedelta(days=30)
    for snap in compute.snapshots.list():
        created = snap.time_created
        if created and created.replace(tzinfo=None) < cutoff:
            size_gb = snap.disk_size_gb or 0
            est_monthly = round(size_gb * 0.05, 2)
            findings.append({
                "type":        "Old Snapshot",
                "severity":    "LOW",
                "resource":    snap.name,
                "rg":          snap.id.split("/")[4],
                "location":    snap.location,
                "detail":      f"Snapshot is {(datetime.utcnow() - created.replace(tzinfo=None)).days} days old ({size_gb} GB)",
                "est_savings": est_monthly,
                "action":      "Review and delete if no longer needed for recovery",
            })

    return findings


# ─────────────────────────────────────────
# STEP 1 — RESOURCE SCANNER (MOCK)
# ─────────────────────────────────────────
def scan_mock(debug=False):
    """Return realistic mock findings for demo purposes."""
    print("  [MOCK] Generating demo resource findings...")
    return [
        {
            "type":        "Unattached Disk",
            "severity":    "HIGH",
            "resource":    "data-disk-prod-001",
            "rg":          "rg-production",
            "location":    "australiaeast",
            "detail":      "512 GB Premium SSD disk sitting idle — was attached to a deleted VM",
            "est_savings": 25.60,
            "action":      "Delete or snapshot and delete if no longer needed",
        },
        {
            "type":        "Unattached Disk",
            "severity":    "HIGH",
            "resource":    "backup-disk-dev-003",
            "rg":          "rg-development",
            "location":    "australiaeast",
            "detail":      "128 GB Standard SSD disk sitting idle for 47 days",
            "est_savings": 6.40,
            "action":      "Delete or snapshot and delete if no longer needed",
        },
        {
            "type":        "Stopped VM",
            "severity":    "MEDIUM",
            "resource":    "vm-dev-jumpbox-01",
            "rg":          "rg-development",
            "location":    "australiaeast",
            "detail":      "VM is deallocated — still paying for OS disk (128 GB Premium SSD) and data disk",
            "est_savings": 8.20,
            "action":      "Delete if no longer needed, or document why it must be retained",
        },
        {
            "type":        "Stopped VM",
            "severity":    "MEDIUM",
            "resource":    "vm-staging-web-02",
            "rg":          "rg-staging",
            "location":    "australiasoutheast",
            "detail":      "VM stopped for 23 days — was used for UAT testing",
            "est_savings": 12.40,
            "action":      "Delete if UAT is complete, or restart if still needed",
        },
        {
            "type":        "Orphaned Public IP",
            "severity":    "LOW",
            "resource":    "pip-old-loadbalancer",
            "rg":          "rg-networking",
            "location":    "australiaeast",
            "detail":      "Static public IP not attached to any resource — load balancer was deleted",
            "est_savings": 3.50,
            "action":      "Delete if not planned for future use — costs ~$3.50/month",
        },
        {
            "type":        "Orphaned Public IP",
            "severity":    "LOW",
            "resource":    "pip-test-vm-removed",
            "rg":          "rg-development",
            "location":    "australiaeast",
            "detail":      "Reserved static IP left over from deleted test VM",
            "est_savings": 3.50,
            "action":      "Delete immediately — no planned use",
        },
        {
            "type":        "Empty Resource Group",
            "severity":    "LOW",
            "resource":    "rg-poc-2024-q1",
            "rg":          "rg-poc-2024-q1",
            "location":    "australiaeast",
            "detail":      "Resource group contains no resources — POC was completed",
            "est_savings": 0,
            "action":      "Delete to keep subscription clean",
        },
        {
            "type":        "Old Snapshot",
            "severity":    "LOW",
            "resource":    "snap-vm-prod-before-migration",
            "rg":          "rg-production",
            "location":    "australiaeast",
            "detail":      "Snapshot is 94 days old (256 GB) — taken before a migration that completed successfully",
            "est_savings": 12.80,
            "action":      "Safe to delete — migration was successful 3 months ago",
        },
        {
            "type":        "Underutilised VM",
            "severity":    "MEDIUM",
            "resource":    "vm-prod-reporting-01",
            "rg":          "rg-production",
            "location":    "australiaeast",
            "detail":      "Standard_D4s_v3 (4 vCPUs) averaging 2.3% CPU over 7 days — massively oversized",
            "est_savings": 45.00,
            "action":      "Resize to Standard_B2s or Standard_D2s_v3 — same workload, half the cost",
        },
        {
            "type":        "Underutilised VM",
            "severity":    "MEDIUM",
            "resource":    "vm-dev-buildagent-02",
            "rg":          "rg-development",
            "location":    "australiaeast",
            "detail":      "Standard_D8s_v3 (8 vCPUs) averaging 1.1% CPU — was over-provisioned for build spikes",
            "est_savings": 89.00,
            "action":      "Switch to Azure DevOps hosted agents or resize to Standard_D2s_v3",
        },
    ]


# ─────────────────────────────────────────
# STEP 2 — COST ANALYSIS (REAL)
# ─────────────────────────────────────────
def analyse_costs_real(debug=False):
    """Pull real cost data from Azure Cost Management."""
    from azure.identity import ClientSecretCredential
    from azure.mgmt.costmanagement import CostManagementClient

    cred   = ClientSecretCredential(
        tenant_id=CONFIG["tenant_id"],
        client_id=CONFIG["client_id"],
        client_secret=CONFIG["client_secret"],
    )
    client = CostManagementClient(cred)
    scope  = f"/subscriptions/{CONFIG['subscription_id']}"

    end   = datetime.utcnow()
    start = end - timedelta(days=30)

    query = {
        "type": "ActualCost",
        "timeframe": "Custom",
        "time_period": {
            "from": start.strftime("%Y-%m-%dT00:00:00Z"),
            "to":   end.strftime("%Y-%m-%dT00:00:00Z"),
        },
        "dataset": {
            "granularity": "Monthly",
            "aggregation": {
                "totalCost": {"name": "PreTaxCost", "function": "Sum"}
            },
            "grouping": [{"type": "Dimension", "name": "ResourceGroupName"}],
        },
    }

    result   = client.query.usage(scope, query)
    by_rg    = {}
    total    = 0

    for row in (result.rows or []):
        cost   = round(float(row[0]), 2)
        rg     = row[2] if len(row) > 2 else "Unknown"
        by_rg[rg] = cost
        total += cost

    top_rgs = sorted(by_rg.items(), key=lambda x: x[1], reverse=True)[:10]

    return {
        "total_30d":   round(total, 2),
        "by_rg":       dict(top_rgs),
        "period":      f"{start.strftime('%d %b')} – {end.strftime('%d %b %Y')}",
        "currency":    "AUD",
    }


# ─────────────────────────────────────────
# STEP 2 — COST ANALYSIS (MOCK)
# ─────────────────────────────────────────
def analyse_costs_mock(debug=False):
    """Return realistic mock cost data."""
    print("  [MOCK] Generating demo cost analysis...")
    end   = datetime.utcnow()
    start = end - timedelta(days=30)
    return {
        "total_30d": 4382.50,
        "by_rg": {
            "rg-production":    2140.20,
            "rg-development":    890.40,
            "rg-staging":        612.30,
            "rg-networking":     380.10,
            "rg-shared-services":220.80,
            "rg-security":       138.70,
        },
        "by_service": {
            "Virtual Machines":        1820.40,
            "Azure SQL Database":       940.20,
            "Storage Accounts":         480.60,
            "Virtual Network":          320.10,
            "Azure Kubernetes Service":  280.90,
            "App Service":              190.40,
            "Azure Firewall":           149.90,
            "Monitor / Log Analytics":  200.00,
        },
        "prev_30d":  3980.10,
        "period":    f"{start.strftime('%d %b')} – {end.strftime('%d %b %Y')}",
        "currency":  "AUD",
    }


# ─────────────────────────────────────────
# STEP 3 — AI RECOMMENDATIONS
# ─────────────────────────────────────────
def get_ai_recommendations(findings, cost_data, debug=False):
    """Use Claude AI to generate plain English recommendations."""
    client = anthropic.Anthropic(api_key=os.getenv("ANTHROPIC_API_KEY"))

    total_savings = sum(f.get("est_savings", 0) for f in findings)
    high          = [f for f in findings if f["severity"] == "HIGH"]
    medium        = [f for f in findings if f["severity"] == "MEDIUM"]

    prompt = f"""You are an Azure FinOps expert. Analyse this Azure subscription cost report and provide clear, actionable recommendations.

COST SUMMARY (Last 30 days):
- Total spend: {cost_data['currency']} ${cost_data['total_30d']:,.2f}
- Period: {cost_data['period']}
- Month-over-month change: {'+' if cost_data['total_30d'] > cost_data.get('prev_30d', cost_data['total_30d']) else ''}{round(((cost_data['total_30d'] - cost_data.get('prev_30d', cost_data['total_30d'])) / max(cost_data.get('prev_30d', 1), 1)) * 100, 1)}%

TOP SPEND BY RESOURCE GROUP:
{json.dumps(cost_data['by_rg'], indent=2)}

WASTE FINDINGS ({len(findings)} issues found):
- HIGH severity: {len(high)} issues
- MEDIUM severity: {len(medium)} issues
- Estimated monthly savings if all fixed: ${total_savings:,.2f}

FINDINGS DETAIL:
{json.dumps([{'type': f['type'], 'resource': f['resource'], 'detail': f['detail'], 'savings': f['est_savings']} for f in findings[:8]], indent=2)}

Provide a JSON response with this exact structure:
{{
  "executive_summary": "<2-3 sentence plain English summary for a CTO>",
  "top_recommendations": [
    {{
      "priority": 1,
      "title": "<short action title>",
      "detail": "<what to do and why>",
      "est_savings": <monthly savings number>,
      "effort": "<Low|Medium|High>"
    }}
  ],
  "quick_wins": ["<action 1>", "<action 2>", "<action 3>"],
  "monthly_savings_potential": <total number>,
  "annual_savings_potential": <total * 12>
}}

Return ONLY valid JSON, no markdown."""

    try:
        resp   = client.messages.create(
            model="claude-sonnet-4-5",
            max_tokens=1000,
            messages=[{"role": "user", "content": prompt}]
        )
        text   = re.sub(r"```json|```", "", resp.content[0].text).strip()
        result = json.loads(text)
        if debug:
            print(f"     AI recommendations generated successfully")
        return result
    except Exception as e:
        print(f"  ⚠️  AI recommendations failed: {e}")
        total_savings = sum(f.get("est_savings", 0) for f in findings)
        return {
            "executive_summary": f"Found {len(findings)} wasteful resources with estimated savings of ${total_savings:.2f}/month.",
            "top_recommendations": [
                {
                    "priority": 1,
                    "title": f["type"] + " — " + f["resource"],
                    "detail": f["action"],
                    "est_savings": f["est_savings"],
                    "effort": "Low"
                } for f in sorted(findings, key=lambda x: x["est_savings"], reverse=True)[:5]
            ],
            "quick_wins": [f["action"] for f in findings[:3]],
            "monthly_savings_potential": total_savings,
            "annual_savings_potential":  total_savings * 12,
        }


# ─────────────────────────────────────────
# STEP 4 — BUILD HTML REPORT
# ─────────────────────────────────────────
SEVERITY_STYLE = {
    "HIGH":   ("#991b1b", "#fee2e2", "🔴"),
    "MEDIUM": ("#92400e", "#fef3c7", "🟡"),
    "LOW":    ("#1e3a5f", "#dbeafe", "🔵"),
}


def _finding_card(f):
    tc, bg, dot = SEVERITY_STYLE.get(f["severity"], ("#374151","#f3f4f6","⚪"))
    savings_html = ""
    if f.get("est_savings", 0) > 0:
        savings_html = f'<span style="color:#059669;font-size:12px;font-weight:600;">💰 Save ${f["est_savings"]:.2f}/mo</span>'

    return f'''
<div style="background:#fff;border:1px solid #e5e7eb;border-radius:12px;
            margin-bottom:12px;overflow:hidden;font-family:-apple-system,sans-serif;">
  <div style="background:{bg};padding:8px 14px;display:flex;
              justify-content:space-between;align-items:center;">
    <span style="font-weight:700;color:{tc};font-size:12px;">{dot} {f["severity"]} — {f["type"]}</span>
    {savings_html}
  </div>
  <div style="padding:12px 14px;">
    <p style="margin:0 0 4px;font-size:14px;font-weight:600;color:#111827;">{f["resource"]}</p>
    <p style="margin:0 0 4px;font-size:12px;color:#6b7280;">📁 {f["rg"]} · 📍 {f["location"]}</p>
    <p style="margin:6px 0 4px;font-size:13px;color:#374151;">{f["detail"]}</p>
    <p style="margin:4px 0 0;font-size:12px;color:#2563eb;">→ {f["action"]}</p>
  </div>
</div>'''


def _recommendation_card(r):
    effort_color = {"Low": "#059669", "Medium": "#d97706", "High": "#dc2626"}.get(r.get("effort","Low"), "#374151")
    return f'''
<div style="background:#fff;border:1px solid #e5e7eb;border-radius:12px;
            margin-bottom:12px;padding:14px;font-family:-apple-system,sans-serif;">
  <div style="display:flex;justify-content:space-between;align-items:flex-start;margin-bottom:8px;">
    <span style="background:#1e3a5f;color:#fff;font-size:11px;font-weight:700;
                 padding:2px 8px;border-radius:4px;">#{r["priority"]}</span>
    <div style="text-align:right;">
      <span style="color:#059669;font-size:13px;font-weight:700;">💰 ${r.get("est_savings",0):,.2f}/mo</span>
      <span style="margin-left:8px;color:{effort_color};font-size:11px;font-weight:600;">
        {r.get("effort","Low")} effort
      </span>
    </div>
  </div>
  <p style="margin:0 0 6px;font-size:14px;font-weight:600;color:#111827;">{r["title"]}</p>
  <p style="margin:0;font-size:13px;color:#6b7280;line-height:1.5;">{r["detail"]}</p>
</div>'''


def _bar(rg, amount, max_amount, currency):
    pct   = int((amount / max(max_amount, 1)) * 100)
    color = "#2563eb" if pct > 60 else "#059669" if pct < 30 else "#d97706"
    return f'''
<div style="margin-bottom:10px;">
  <div style="display:flex;justify-content:space-between;margin-bottom:4px;">
    <span style="font-size:12px;color:#374151;font-weight:500;">{rg}</span>
    <span style="font-size:12px;color:#374151;font-weight:600;">{currency} ${amount:,.2f}</span>
  </div>
  <div style="background:#f3f4f6;border-radius:4px;height:8px;">
    <div style="background:{color};width:{pct}%;height:8px;border-radius:4px;"></div>
  </div>
</div>'''


def build_html_report(findings, cost_data, ai, mock=False):
    date_str     = datetime.now().strftime("%A, %d %B %Y")
    total_savings= sum(f.get("est_savings", 0) for f in findings)
    high_count   = len([f for f in findings if f["severity"] == "HIGH"])
    med_count    = len([f for f in findings if f["severity"] == "MEDIUM"])
    low_count    = len([f for f in findings if f["severity"] == "LOW"])
    currency     = cost_data.get("currency", "AUD")
    mock_banner  = '<div style="background:#fef3c7;border:1px solid #f59e0b;border-radius:8px;padding:10px 16px;margin-bottom:20px;font-size:13px;color:#92400e;text-align:center;"><strong>⚠️ Demo Mode</strong> — This report uses mock data. Connect a real Azure subscription to see live results.</div>' if mock else ""

    finding_cards  = "".join(_finding_card(f) for f in findings)
    rec_cards      = "".join(_recommendation_card(r) for r in ai.get("top_recommendations", [])[:5])
    max_rg_spend   = max(cost_data["by_rg"].values()) if cost_data["by_rg"] else 1
    bar_charts     = "".join(_bar(rg, amt, max_rg_spend, currency) for rg, amt in cost_data["by_rg"].items())
    quick_wins_html= "".join(f'<li style="margin:6px 0;font-size:13px;color:#374151;">✅ {w}</li>' for w in ai.get("quick_wins", []))

    mom_change = cost_data["total_30d"] - cost_data.get("prev_30d", cost_data["total_30d"])
    mom_pct    = round((mom_change / max(cost_data.get("prev_30d", 1), 1)) * 100, 1)
    mom_color  = "#dc2626" if mom_change > 0 else "#059669"
    mom_sign   = "+" if mom_change > 0 else ""

    return f'''<!DOCTYPE html>
<html><head><meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Azure Cost Optimizer Report — {date_str}</title>
</head>
<body style="margin:0;padding:0;background:#f3f4f6;font-family:-apple-system,sans-serif;">
<div style="max-width:760px;margin:0 auto;padding:24px 16px;">

  {mock_banner}

  <!-- Header -->
  <div style="background:linear-gradient(135deg,#1e3a5f,#2563eb);
              border-radius:16px;padding:28px 32px;margin-bottom:20px;color:#fff;">
    <h1 style="margin:0 0 6px;font-size:22px;">☁️ Azure Cost Optimizer</h1>
    <p style="margin:0;opacity:.85;font-size:13px;">{date_str} · Subscription analysis report</p>
  </div>

  <!-- Executive Summary -->
  <div style="background:#fff;border:1px solid #e5e7eb;border-radius:12px;
              padding:16px 20px;margin-bottom:20px;">
    <h3 style="margin:0 0 8px;font-size:14px;color:#6b7280;font-weight:500;text-transform:uppercase;letter-spacing:0.05em;">Executive Summary</h3>
    <p style="margin:0;font-size:14px;color:#374151;line-height:1.6;">{ai.get("executive_summary","")}</p>
  </div>

  <!-- Stats row -->
  <table width="100%" cellpadding="0" cellspacing="0" style="margin-bottom:20px;">
    <tr>
      <td style="background:#fff;border:1px solid #e5e7eb;border-radius:12px;padding:16px;text-align:center;width:25%;">
        <div style="font-size:22px;font-weight:800;color:#1e3a5f;">{currency} ${cost_data["total_30d"]:,.0f}</div>
        <div style="font-size:11px;color:#6b7280;margin-top:2px;">30-day spend</div>
        <div style="font-size:11px;color:{mom_color};margin-top:2px;font-weight:600;">{mom_sign}{mom_pct}% MoM</div>
      </td>
      <td width="10"></td>
      <td style="background:#fee2e2;border:1px solid #fca5a5;border-radius:12px;padding:16px;text-align:center;width:25%;">
        <div style="font-size:22px;font-weight:800;color:#991b1b;">{high_count}</div>
        <div style="font-size:11px;color:#991b1b;margin-top:2px;">🔴 High severity</div>
      </td>
      <td width="10"></td>
      <td style="background:#fef3c7;border:1px solid #fcd34d;border-radius:12px;padding:16px;text-align:center;width:25%;">
        <div style="font-size:22px;font-weight:800;color:#92400e;">{med_count}</div>
        <div style="font-size:11px;color:#92400e;margin-top:2px;">🟡 Medium severity</div>
      </td>
      <td width="10"></td>
      <td style="background:#d1fae5;border:1px solid #6ee7b7;border-radius:12px;padding:16px;text-align:center;width:25%;">
        <div style="font-size:22px;font-weight:800;color:#065f46;">${total_savings:,.0f}</div>
        <div style="font-size:11px;color:#065f46;margin-top:2px;">💰 Monthly savings</div>
      </td>
    </tr>
  </table>

  <!-- Spend by Resource Group -->
  <div style="background:#fff;border:1px solid #e5e7eb;border-radius:12px;
              padding:16px 20px;margin-bottom:20px;">
    <h3 style="margin:0 0 16px;font-size:14px;color:#111827;">📊 Spend by Resource Group — Last 30 Days</h3>
    {bar_charts}
  </div>

  <!-- AI Recommendations -->
  <div style="margin-bottom:20px;">
    <h3 style="margin:0 0 12px;font-size:16px;color:#111827;">🤖 Top Recommendations</h3>
    {rec_cards}
  </div>

  <!-- Quick Wins -->
  <div style="background:#f0fdf4;border:1px solid #bbf7d0;border-radius:12px;
              padding:16px 20px;margin-bottom:20px;">
    <h3 style="margin:0 0 10px;font-size:14px;color:#065f46;">⚡ Quick Wins — Do These First</h3>
    <ul style="margin:0;padding-left:16px;">
      {quick_wins_html}
    </ul>
  </div>

  <!-- All Findings -->
  <div style="margin-bottom:20px;">
    <h3 style="margin:0 0 12px;font-size:16px;color:#111827;">
      🔍 All Findings ({len(findings)} issues · {high_count} high · {med_count} medium · {low_count} low)
    </h3>
    {finding_cards}
  </div>

  <!-- Savings Summary -->
  <div style="background:linear-gradient(135deg,#065f46,#059669);
              border-radius:12px;padding:20px 24px;margin-bottom:20px;color:#fff;text-align:center;">
    <p style="margin:0 0 4px;font-size:13px;opacity:.85;">Estimated savings if all issues resolved</p>
    <p style="margin:0;font-size:32px;font-weight:800;">{currency} ${ai.get("monthly_savings_potential",total_savings):,.2f} / month</p>
    <p style="margin:4px 0 0;font-size:14px;opacity:.85;">{currency} ${ai.get("annual_savings_potential",total_savings*12):,.2f} / year</p>
  </div>

  <!-- Footer -->
  <div style="text-align:center;padding:16px;color:#9ca3af;font-size:11px;">
    Generated by Azure Cost Optimizer ·
    <a href="https://jjawa11.github.io" style="color:#2563eb;">jjawa11.github.io</a>
  </div>

</div>
</body></html>'''


# ─────────────────────────────────────────
# STEP 5 — SEND EMAIL
# ─────────────────────────────────────────
def send_report(html, findings, cost_data, preview_only=False):
    total_savings = sum(f.get("est_savings", 0) for f in findings)

    with open("cost_report.html", "w") as f:
        f.write(html)
    print("💾 Saved cost_report.html")

    if preview_only:
        print("👀 Preview mode — not sending email.")
        return

    sender   = CONFIG["email_sender"]
    password = CONFIG["email_password"]
    if not sender or not password:
        print("⚠️  EMAIL_SENDER / EMAIL_PASSWORD not set — HTML saved only.")
        return

    subject = (
        f"☁️ Azure Cost Report {datetime.now().strftime('%d %b')} "
        f"— {len(findings)} issues · Save ${total_savings:.0f}/mo"
    )
    msg = MIMEMultipart("alternative")
    msg["Subject"] = subject
    msg["From"]    = sender
    msg["To"]      = CONFIG["email"]
    msg.attach(MIMEText(html, "html"))

    try:
        with smtplib.SMTP_SSL("smtp.gmail.com", 465) as s:
            s.login(sender, password)
            s.sendmail(sender, CONFIG["email"], msg.as_string())
        print(f"✅ Report sent to {CONFIG['email']}")
    except Exception as e:
        print(f"❌ Email error: {e}")


# ─────────────────────────────────────────
# MAIN
# ─────────────────────────────────────────
def main():
    parser = argparse.ArgumentParser(description="Azure Cost Optimizer")
    parser.add_argument("--mock",    action="store_true", help="Use mock data (no Azure needed)")
    parser.add_argument("--preview", action="store_true", help="Save HTML only, no email")
    parser.add_argument("--debug",   action="store_true", help="Verbose output")
    args = parser.parse_args()

    print(f"\n{'='*55}")
    print(f"  Azure Cost Optimizer — {datetime.now().strftime('%Y-%m-%d %H:%M')}")
    if args.mock:
        print(f"  Mode: DEMO (mock data)")
    print(f"{'='*55}\n")

    # Scan resources
    print("🔍 Scanning resources...")
    findings = scan_mock(args.debug) if args.mock else scan_real(args.debug)
    print(f"   Found {len(findings)} issues\n")

    # Analyse costs
    print("💰 Analysing costs...")
    cost_data = analyse_costs_mock(args.debug) if args.mock else analyse_costs_real(args.debug)
    print(f"   30-day spend: {cost_data['currency']} ${cost_data['total_30d']:,.2f}\n")

    # AI recommendations
    print("🤖 Generating AI recommendations...")
    ai = get_ai_recommendations(findings, cost_data, args.debug)
    print(f"   Done — ${ai.get('monthly_savings_potential',0):,.2f}/mo savings identified\n")

    # Build and send report
    print("📧 Building report...")
    html = build_html_report(findings, cost_data, ai, mock=args.mock)
    send_report(html, findings, cost_data, preview_only=args.preview)

    print(f"\n{'='*55}")
    print(f"  Done. {len(findings)} issues · ${sum(f.get('est_savings',0) for f in findings):,.2f}/mo savings")
    print(f"{'='*55}\n")


if __name__ == "__main__":
    main()
