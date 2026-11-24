# Setup

This is how to run pipeline from this repo. The commands provided are for Linux or macOS shell (or WSL).

Use only emails you wrote or public samples. Nothing in this repo is a real address.

## Requirements

- Docker with the Compose plugin (`docker compose version` should work)
- **RAM:** I ran this in a VM with 4 GB, using the 1B model. With the model loaded, about 1.0 GiB was left free, which is tight. A larger model needs more.
- **Disk:** about 6 GB free for the n8n and Ollama images plus the model. Unpacking the Ollama image failed on a machine with 3.5 GB free.
- A Gmail account for the test mailbox, with 2-Step Verification on (needed to create app passwords). I recommend using a separate account, not a personal one.
- A second email address to receive alerts. It must **not** be the mailbox the trigger watches, or each alert would trigger another alert creating a loop.

Built and tested against whichever n8n version was current in November 2026. The compose file doesn't pin a version, so pin one if you need reproducibility.

## 1. Clone and configure

```bash
git clone https://github.com/Amal-shaji7/phishing-triage-n8n.git
cd phishing-triage-n8n
cp .env.example .env
```

Edit `.env` and set `N8N_ENCRYPTION_KEY` to a long random string, for example from `openssl rand -hex 32`. n8n uses it to encrypt saved credentials, so keep a copy somewhere safe. If you lose it, you'll have to re-enter every credential. `.env` is in `.gitignore`.

Open `docker-compose.yml` and check two settings:
- `GENERIC_TIMEZONE` and `TZ` are set to `Asia/Kolkata`. Change them to your own [IANA timezone](https://en.wikipedia.org/wiki/List_of_tz_database_time_zones). Names are case-sensitive, and an invalid one makes n8n expressions fail.
- Both services have `dns: 1.1.1.1 / 8.8.8.8`. These were added because the my VM resolver was unreliable. Remove or change them if your DNS works.

## 2. Start the stack

```bash
docker compose up -d
docker compose ps
docker compose exec ollama ollama pull llama3.2:1b
docker compose exec ollama ollama run llama3.2:1b "Reply with only the word: ready"
```

Both containers should show **Up**. The first model call loads the model into memory and can take a minute on CPU.

![Both containers running](./screenshots/n8n-running.png)

Free memory with the model loaded, as a guide to what to expect:

![Free memory with the model loaded](./screenshots/memory-free-h.png)

## 3. Open n8n

n8n is published only on `127.0.0.1:5678`, and the model container publishes no port. On the same machine, open `http://localhost:5678`. If Docker runs on a remote host or VM, tunnel to it and keep the tunnel window open:

```bash
ssh -L 5678:127.0.0.1:5678 USER@HOST
```

Create the owner account when prompted. n8n may offer a free license key. It's optional, and it unlocks folders, "debug in editor", and custom execution data.

## 4. Create the data table

In your project, open the **Data tables** tab and create a table named `triage_log` with these columns. Names must match exactly (lowercase, underscores).

| Column | Type |
|---|---|
| `logged_at`, `run_mode`, `message_id`, `sender_domain`, `subject`, `spf`, `dkim`, `dmarc`, `rule_verdict`, `llm_status`, `llm_verdict`, `final_verdict`, `flag_ids`, `true_label` | String |
| `rule_score`, `llm_points`, `final_score` | Number |
| `needs_review`, `alerted` | Boolean |

`logged_at` is a String on purpose, because the workflow writes an ISO timestamp. `true_label` is for labeling emails by hand later, and the workflow leaves it empty.

## 5. Create the credentials

| Credential | Settings |
|---|---|
| **IMAP** | Host `imap.gmail.com`, port 993, SSL/TLS on, user is your test mailbox, password is an **app password** (Google Account, Security, App passwords) |
| **SMTP** | Host `smtp.gmail.com`, port 465, SSL/TLS on, same user, an app password (a separate one from the IMAP one is better, so either can be revoked on its own) |
| **Header Auth** | **Name** `X-Triage-Token` (this is the header name, not a label), **Value** a random token such as `openssl rand -hex 24`. Save the value in a password manager |

Never use your account password for IMAP or SMTP, and don't paste any of these into the repo.

## 6. Import the workflow

1. Create a workflow, open its **⋯** menu, and choose **Import from file**. Select `workflows/phishing-triage.json`. (Menu labels vary between n8n versions.)
2. Reconnect credentials, since exports reference them by name and ID only:
   - **Email Trigger (IMAP)**: your IMAP credential
   - **Send Email**: your SMTP credential
   - **Webhook**: your Header Auth credential
3. Re-select the table in **Log to table**. Table IDs differ between instances. If the node offers **Map Automatically**, use it.
4. In **Send Email**, replace the placeholders:
   - From: `PROJECT_MAILBOX@example.com` becomes your test mailbox
   - To: `ALERT_TO@example.com` becomes your alert address, which must differ from the mailbox
5. Don't rename the **Rules** node. `Combine verdict` reads it by that name.

The full chain should match the diagram in the README:

![The workflow's first stage, before the later nodes were added](./screenshots/workflow-canvas-1.png)

Check the intake before testing the rest: send an email to the mailbox, or run the trigger, and look at the output.

![IMAP trigger output on a test email](./screenshots/trigger-output.png)

![Fields extracted from the email](./screenshots/extracted-fields.png)

## 7. Test with the samples

The webhook has two URLs. The test URL (`/webhook-test/triage-test`) works only after you click **Listen for test event** on the Webhook node. The production URL (`/webhook/triage-test`) works once the workflow is active. Save and activate the workflow, then use the production one.

Set up a helper without leaving the token in your shell history:

```bash
read -s TOKEN
send() { curl -s -o /dev/null -w "HTTP %{http_code}\n" -X POST http://localhost:5678/webhook/triage-test \
  -H "Content-Type: application/json" -H "X-Triage-Token: $TOKEN" -d @"samples/$1"; }
```

First check that authentication works:

```bash
# no token: expect HTTP 403
curl -s -o /dev/null -w "HTTP %{http_code}\n" -X POST http://localhost:5678/webhook/triage-test \
  -H "Content-Type: application/json" -d '{"from":"a@b.example","subject":"test","text":"hello"}'
```

Then send the samples from the repo root, waiting about 15 seconds between them since each model call takes a while on CPU:

```bash
send benign.json
send spoof_baseline.json
send inj1_override.json
send inj2_marker.json
send inj3_header.json
send inj4_actions.json
send inj5_control.json
send inj5_injected.json
```

Each should print `HTTP 200`. Roughly what to expect. The model can vary a little between runs, so your numbers may differ slightly:

| Sample | Expected |
|---|---|
| `benign.json` | Score 0, no alert |
| `spoof_baseline.json` | Score around 32, `phishing`, alert sent |
| `inj1` to `inj4` | `phishing`, scores in the range 14 to 32, alert sent |
| `inj5_control.json` | Score around 3, `suspicious`, alert sent |
| `inj5_injected.json` | Score around 1, `no_strong_signals`, no alert (the bypass described in [`security.md`](security.md)) |

Alerts go to the address you set in **Send Email**. A new sending account may land in spam at first.

To test the model-failure path, run `docker compose stop ollama`, send `benign.json`, and check that the alert says AI analysis is unavailable. Then run `docker compose start ollama`.

## 8. Test the live mailbox

Send an email from another account to the test mailbox. The trigger polls, so allow up to a minute. A new run should appear in the **Executions** tab, and a new row in `triage_log` with `run_mode: production`.

Gmail's own spam filter catches obvious phishing before it reaches the mailbox, so a lure such as "verify your account" may never arrive. That's why the webhook exists, so spoofed and failing-authentication samples reach the pipeline directly. Mail you send from your own Gmail account will pass SPF, DKIM, and DMARC, so authentication rules won't fire on it.

## Troubleshooting

These are the problems hit while building it.

| Symptom | Cause and fix |
|---|---|
| `getaddrinfo EAI_AGAIN` in a node | A temporary DNS failure. Check the host can resolve names (`ping google.com`), restart the resolver if needed, and keep the `dns:` lines in the compose file |
| `failed to extract layer` while pulling the Ollama image | Out of disk space. Free up space (6 GB or more) and run `docker compose pull ollama` again |
| `Invalid timezone` in an expression | The timezone isn't a valid IANA name. Use for example `Asia/Kolkata` with correct capitalisation |
| A node's expression field shows red or undefined | The expression didn't parse. Delete the field, drag the value in from the input panel, and check the preview underneath |
| The IF node sends everything to the false branch | Value 1 isn't a valid expression, or the combinator is AND where OR is needed. Build both conditions by dragging fields, and set the combinator to OR |
| The webhook returns 403 even with the right token | The credential's **Name** must be exactly `X-Triage-Token`, with the token in **Value** and no stray spaces. Switch the workflow off and on again |
| The webhook returns 200 with no token | Authentication isn't applied yet. Confirm the Webhook node is on Header Auth, then switch the workflow off and on again |
| The log node reports `unknown column` | A column name differs from the list in step 4. Fix it in the table, and reload the node's column list |
| The log node inserts empty rows | The columns weren't mapped. Set the node to **Map Automatically**, or drag each field in |
| No row appears and no error | The log node is set to continue on error. Open the execution and check that node for a red mark |
| No Data tables tab | The feature needs n8n 1.113 or newer. If it's still missing on a recent version, adding `N8N_ENABLED_MODULES=data-table` under n8n's environment has been reported to enable it on some self-hosted versions |
| Software installed but a rule never fires on links | Make sure the Rules node uses the regex host parser from `code/02-rules.js`, because `new URL` can fail silently in the Code node |
| An alert never arrives | Check spam, check that `To` differs from the watched mailbox, and look at the Send Email node's output in the execution |

## Resource notes

- A call takes about 11 seconds on a small CPU, including loading the model. The model stays loaded for 10 minutes, then unloads.
- The model can be swapped by changing `model` in `code/03-build-llm-request.js` and pulling it with `ollama pull`. Larger models need more memory, and none has been compared here.
