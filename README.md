# Azure Cost Optimizer ☁️💰

An automated Azure FinOps tool that scans your subscription for wasteful resources, analyses your cost data, and generates AI-powered recommendations with estimated monthly savings.

## What it does

**Resource Scanner**
- Unattached managed disks (paying for storage doing nothing)
- Stopped/deallocated VMs still incurring disk costs
- Orphaned public IPs not attached to anything
- Empty resource groups
- Old snapshots (>30 days)
- Underutilised VMs (CPU <5% over 7 days)

**Cost Analyser**
- Last 30 days total spend
- Breakdown by resource group
- Month-over-month cost change
- Top spending services

**AI Recommendations**
- Executive summary in plain English
- Ranked action list with effort vs savings
- Quick wins to action immediately
- Annual savings projection

**Output**
- Terminal output with live progress
- HTML report saved locally (`cost_report.html`)
- Email digest sent to your inbox

## Demo mode

Run without any Azure credentials to see a full demo report with realistic mock data:

```bash
python3 cost_optimizer.py --mock --preview
```

## Setup (real Azure subscription)

### 1. Install dependencies

```bash
pip3 install -r requirements.txt
```

### 2. Create a Service Principal

```bash
az login
az ad sp create-for-rbac \
  --name "cost-optimizer" \
  --role "Reader" \
  --scopes /subscriptions/YOUR_SUBSCRIPTION_ID
```

This outputs `appId` (client ID), `password` (client secret), and `tenant`.

For cost data you also need the **Cost Management Reader** role:
```bash
az role assignment create \
  --assignee YOUR_CLIENT_ID \
  --role "Cost Management Reader" \
  --scope /subscriptions/YOUR_SUBSCRIPTION_ID
```

### 3. Configure environment

```bash
cp .env.example .env
```

Fill in your values:
```
AZURE_SUBSCRIPTION_ID=...
AZURE_TENANT_ID=...
AZURE_CLIENT_ID=...
AZURE_CLIENT_SECRET=...
ANTHROPIC_API_KEY=...
EMAIL_SENDER=...
EMAIL_PASSWORD=...
```

### 4. Run

```bash
# Full run + email
python3 cost_optimizer.py

# Save HTML only, no email
python3 cost_optimizer.py --preview

# Verbose output
python3 cost_optimizer.py --debug

# Demo mode (no Azure needed)
python3 cost_optimizer.py --mock --preview
```

## Automate with GitHub Actions

Add a scheduled workflow to run weekly and email you the report automatically.

Add these secrets to your repo:
- `AZURE_SUBSCRIPTION_ID`
- `AZURE_TENANT_ID`
- `AZURE_CLIENT_ID`
- `AZURE_CLIENT_SECRET`
- `ANTHROPIC_API_KEY`
- `EMAIL_SENDER`
- `EMAIL_PASSWORD`

## Project structure

```
azure-cost-optimizer/
├── cost_optimizer.py    # Main script — scan, analyse, report
├── requirements.txt     # Python dependencies
├── .env.example         # Environment variables template
├── .gitignore
└── README.md
```

## Built by

**Jayant Jawa** — Senior Azure Cloud Engineer, Melbourne
[jjawa11.github.io](https://jjawa11.github.io) · [LinkedIn](https://linkedin.com/in/jayant-jawa-8a11101b9) · [GitHub](https://github.com/Jjawa11)
