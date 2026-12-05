# autonomous-soc-triage-agent

Markdown
# Autonomous Tier-1/Tier-2 SOC Triage Agent

Self-hosted, zero-lock-in AI SOC triage service that ingests **Wazuh** SIEM alerts, extracts IOCs, enriches against **MISP**, runs local LLM analysis (**Ollama / vLLM**), logs every decision to SQLite, and escalates confirmed threats to **TheHive 5** or **Shuffle SOAR**.

## Security Architecture
- **Prompt-Injection Isolation:** Wraps untrusted log payloads in `<UNTRUSTED_ALERT_DATA>` delimiters and enforces strict JSON output.
- **Constant-Time Auth:** Uses `hmac.compare_digest` for `X-SOC-API-Key` validation.
- **Least-Privilege Container:** Non-root user, read-only root filesystem, `cap_drop: ALL`, `no-new-privileges:true`, bound to `127.0.0.1` (place behind Nginx/Caddy TLS).

## Quick Start
1. Copy `.env.example` to `.env` and set a strong `SOC_API_KEY`.
2. Ensure Ollama (`ollama run qwen2.5:7b`) or vLLM is running locally.
3. Launch with Docker:
   ```bash
   docker compose up -d --build
Test with the sample Wazuh alert:

Bash
curl -X POST [http://127.0.0.1:8080/webhook/wazuh](http://127.0.0.1:8080/webhook/wazuh) \
  -H "Content-Type: application/json" \
  -H "X-SOC-API-Key: YOUR_KEY" \
  -d @tests/sample_wazuh_alert.json

---

### Step 3: Push to GitHub

```bash
git init
git add .
git commit -m "Initial commit: Autonomous Tier-1/Tier-2 SOC Triage Agent"
git branch -M main

# Create and push via GitHub CLI (or create repo manually on GitHub)
gh repo create autonomous-soc-triage-agent --public --source=. --remote=origin --push
Step 4: Configure, Run, and Test
Generate an API key and configure .env:

Bash
cp .env.example .env
openssl rand -hex 32
Paste the generated key into SOC_API_KEY inside .env. Update LLM_API_URL and LLM_MODEL to match your local Ollama or vLLM instance.

Start the service:

Bash
docker compose up -d --build
Verify health and send a test Wazuh alert:

Bash
curl http://127.0.0.1:8080/health

curl -s -X POST http://127.0.0.1:8080/webhook/wazuh \
  -H "Content-Type: application/json" \
  -H "X-SOC-API-Key: YOUR_SOC_API_KEY" \
  -d @tests/sample_wazuh_alert.json | jq .
Check the audit log:

Bash
curl -s http://127.0.0.1:8080/audit/recent \
  -H "X-SOC-API-Key: YOUR_SOC_API_KEY" | jq .
Step 5: Connect to a Live Wazuh Manager
On your Wazuh Manager server:

Copy wazuh/custom-soc-triage.py to /var/ossec/integrations/custom-soc-triage (note: custom integration names must start with custom-):

Bash
sudo cp wazuh/custom-soc-triage.py /var/ossec/integrations/custom-soc-triage
sudo chown root:wazuh /var/ossec/integrations/custom-soc-triage
sudo chmod 750 /var/ossec/integrations/custom-soc-triage
Add this block inside <ossec_config> in /var/ossec/etc/ossec.conf:

XML
<integration>
  <name>custom-soc-triage</name>
  <hook_url>https://your-soc-agent-domain/webhook/wazuh</hook_url>
  <api_key>YOUR_SOC_API_KEY</api_key>
  <level>7</level>
  <alert_format>json</alert_format>
</integration>
Restart Wazuh Manager:

Bash
sudo systemctl restart wazuh-manager
