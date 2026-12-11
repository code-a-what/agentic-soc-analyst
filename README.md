# Agentic SOC Analyst - live on Gmail + SMS

Pipeline (LangGraph): **Triage -> (benign shortcut | Investigation -> Response)**, then SQLite store, live console, Gmail sidebar, SMS reply.

## 1. Run the backend (your laptop)
    pip install -r requirements.txt
    cp .env.example .env          # set SOC_API_KEY to a long random string
    python -m uvicorn backend.app:app --port 8000
Open http://localhost:8000 for the live console. Paste a message into "Try a message" to test.
Tests: `python -m pytest tests`

## 2. Make it reachable by Google (public HTTPS)
Apps Script runs on Google's servers, so it cannot see localhost. Use a tunnel:
    cloudflared tunnel --url http://localhost:8000      (or: ngrok http 8000)
Copy the https URL it prints.

## 3. Gmail add-on
1. Go to script.google.com -> New project. Enable *Project Settings -> Show appsscript.json*.
2. Paste `gmail_addon/appsscript.json` and `gmail_addon/Code.gs`.
3. Replace `https://YOUR-PUBLIC-URL` (both files) with your tunnel URL, and set `API_KEY` to your SOC_API_KEY.
4. Run `setup` once and accept the permissions (this also installs the 1-minute auto-scan trigger).
5. Deploy -> Test deployments -> Gmail add-on -> Install. Refresh Gmail; the SOC icon appears in the right sidebar.
Open any email -> verdict card. New inbox mail gets labels SOC/Safe, SOC/Caution, SOC/Phishing.
If Google rejects the 1-minute trigger, change `everyMinutes(1)` to `everyHours(1)`.

## 4. SMS (Twilio)
Create a Twilio number, set "A message comes in" webhook to `https://<tunnel>/sms` (POST). Text it a suspicious message and you get the verdict back, and it appears in the console. Forward suspicious texts from your phone to that number. (Apps cannot read your phone's native SMS inbox without an Android app.)

## 5. Optional
- `ANTHROPIC_API_KEY` in `.env` -> Claude writes the explanation instead of the template.
- Click "It's phishing / It's safe" on verdicts, then **Retune from feedback**: hill climbing adjusts the triage weights.

## Honest limits
- Weights are hand-set priors over real signals (SPF/DKIM, domain age via RDAP, lookalike brands, links, urgency), NOT the synthetic decision tree: that data was too clean to transfer.
- Domain age needs internet access to rdap.org; if unreachable it is treated as unknown.
- The entity graph and similar-incident search only know messages this system has seen (plus 5 seed patterns), so campaign detection improves over time.
- Actions are advisory: labels only, nothing is deleted or moved. Twilio webhook signature checking is not implemented.
- The tunnel URL exposes your server; keep SOC_API_KEY set. Email text is stored in local soc.db.
