# n8n — Incident Response Automation

n8n runs as a standalone container (see root `docker-compose.yml`) and is
reachable at `http://localhost:5678`.

## First-time login

n8n deprecated basic auth (`N8N_BASIC_AUTH_*`) starting in v1.0. The first
time you open `http://localhost:5678`, you'll see a **"Set up owner
account"** screen instead of a login prompt — this is normal n8n behavior,
not specific to LogSHIELD. Fill in any email/name and a password (8+ chars,
1 number, 1 capital letter) to create your n8n account. You'll use these
credentials to log in on every future visit; there's no way to disable this
screen in current n8n versions.

## Importing the LogSHIELD workflow

`workflows/logshield-incident-response.json` is a starter workflow: a
webhook trigger that receives alert data from the backend, formats it,
branches on severity, and for **critical/high** alerts fires two things
in parallel - it calls back into LogSHIELD to block the offending IP, and
it sends a real email alert via n8n's built-in `Send Email` node.

To import it:

1. Open `http://localhost:5678` and log in (see "First-time login" above).
2. Click **Add workflow** → **Import from File** (or drag the file onto the canvas).
3. Select `n8n/workflows/logshield-incident-response.json`.
4. **Required - Automation Key:** open the **"Block Source IP"** node and
   replace `REPLACE_WITH_YOUR_AUTOMATION_API_KEY` in its header parameters
   with the same value you set for `AUTOMATION_API_KEY` in LogSHIELD's
   `.env`. If you haven't set one yet, generate one (`openssl rand -hex 16`
   or similar), put it in both places, and restart the backend
   (`docker compose up -d backend`).
5. **Required - Email:** open the **"Send Email Alert"** node:
   - Replace `REPLACE_WITH_YOUR_SOC_EMAIL` with the real recipient address.
   - Click the **Credentials** dropdown → **Create New Credential** → enter
     your SMTP host/port/username/password. This is n8n's own encrypted
     credential store, completely separate from LogSHIELD's `.env` - a
     Gmail account with an [App Password](https://myaccount.google.com/apppasswords),
     Mailgun, Brevo, or any SMTP provider works.
6. Click the workflow's **Activate** toggle (top right) to turn it on.
7. Want Slack/Discord/Teams/SMS too? Add another node wired from the same
   "true" output of "Is Critical or High?" - it'll fire in parallel with
   the other two, no need to chain them.

### What "Block Source IP" actually does (and doesn't do)

This node calls LogSHIELD's own `/settings/automation/block-ip` endpoint.
As of this version, that endpoint **really does block the IP** - it runs
`iptables -I INPUT -s <ip> -j DROP` inside the backend container itself,
so that IP genuinely cannot reach LogSHIELD's API anymore. The block-list
entry's status flips to `applied` once this succeeds.

**Important scope boundary:** this protects LogSHIELD's own backend
server - it does **not** reach out and configure your host machine's
firewall, your router, or any external infrastructure. If you want the
block enforced at your actual network perimeter too, either:

- Add a second node after "Block Source IP" that calls your firewall's own
  API (pfSense, Cloudflare, an AWS Security Group, etc.), or
- Run an external script/cron job that polls LogSHIELD's
  `GET /api/v1/settings/blocked-ips` endpoint and applies pending entries
  to your real firewall.

This requires the backend container to have the `NET_ADMIN` capability and
`iptables` installed (already set up in `docker-compose.yml` /
`backend/Dockerfile`). If you deploy the backend outside Docker or without
that capability, blocks will be recorded but left `pending` rather than
`applied` - check the **Settings** page's "Firewall Enforcement" status.

You can view and manually manage the block list (add/remove/mark applied)
from the **Settings** page in LogSHIELD at any time.

The backend calls this workflow automatically whenever a **critical or
high** severity alert is created (see `app/services/n8n_notify.py`), and
you can also trigger it manually per-alert from the **Incident Response**
page in LogSHIELD.

**Note:** this workflow JSON was authored by hand against n8n's documented
node schema, but could not be test-imported into a live n8n instance during
development (no reachable n8n instance in the build environment). If
import fails or a node shows a schema warning, rebuild the flagged node
from scratch in the n8n UI using the same webhook path (`logshield-incident`)
so the backend integration keeps working.

**Known issue, fixed:** an earlier version of this file had the webhook
trigger set to respond immediately while also including a separate
"Respond to Webhook" node, which n8n rejects with `Unused Respond to
Webhook node found in the workflow`. If you imported an older copy and hit
this, open the **LogSHIELD Alert Webhook** node and change its **Respond**
setting from "Immediately" to "Using Respond to Webhook Node" - or just
re-import this fixed file.

