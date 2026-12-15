# Threat intel assistant

[![tests](https://github.com/theosedge-369/threat-intel-assistant/actions/workflows/tests.yml/badge.svg)](https://github.com/theosedge-369/threat-intel-assistant/actions/workflows/tests.yml)

A personal threat intelligence assistant that runs at home in one small Docker container. It reads public security feeds, throws away the noise, asks an AI model to rate what is left, and sends me a short brief on Telegram. A second part looks up an indicator (an IP, domain, URL or file hash) on demand and writes a short research report.

It uses public open-source intelligence only. No work or employer data goes into it.

## What it does

1. **Collect.** Every 30 minutes it pulls the CISA advisories feed, the CISA Known Exploited Vulnerabilities (KEV) catalog and The DFIR Report. Each article is stored once in SQLite, so nothing is triaged twice.
2. **Filter.** A keyword list (`config/keywords.yaml`) drops articles that don't touch exploitation, ransomware, watched threat actors, current attacker techniques or financial-sector threats. Only matches go on to the model, which keeps cost low.
3. **Triage.** Claude Haiku rates each article CRITICAL, DAILY, WEEKLY or SKIP, says why, and tags MITRE ATT&CK techniques. For thin feed entries it fetches the full article body first. Results go to a JSONL log and the database.
4. **Deliver.** CRITICAL items go to Telegram right away. DAILY and WEEKLY items are batched into one digest each. A safety flag, `TELEGRAM_ENABLED=false` by default, makes it log what it *would* send, so routing can be checked before anything goes out.
5. **Research on demand.** `/research <indicator>` (off by default) works out what kind of indicator it is, queries ThreatFox, URLhaus, MalwareBazaar and Feodo Tracker, then asks Claude Opus for one short report. Results are cached so the same lookup isn't paid for twice.

## Security design

I built this the way I'd want a vendor tool on my network to behave.

- **No open ports.** The container accepts no inbound connections. The Telegram listener is an outbound long-poll, not a server.
- **Non-root container** with memory and CPU limits, and config mounted read-only.
- **Secrets only in `.env`**, which is gitignored. The repo ships `.env.example` with blanks.
- **Token scrubbing.** During testing I found that the HTTP library's default logging printed the full Telegram API URL, bot token included, into the container log. I fixed it by silencing that logger and routing every log line that could carry the URL through a scrubber that writes `<token-redacted>`. Then I rotated the token.
- **Only one person can use `/research`.** Every incoming update must match an allowed user ID, chat ID and thread ID before anything else happens. Anything else is dropped silently, never answered and never billed.
- **Spend caps in code, not in the prompt.** Daily and per-run dollar limits are checked and reserved before each model call. If the budget can't cover a report, the run still returns the raw lookup data.
- **Nothing internal goes to the model.** The analyst context in `config/analyst_context.md` is generic public knowledge, because the prompt leaves the network.
- **A failing source never kills a run.** It is marked unavailable and the report is marked partial.

## Run it

```bash
cp .env.example .env        # fill in your keys and Telegram IDs
docker compose up -d --build
docker compose logs -f threatintel
```

Local dry run and tests (all network calls in the tests are mocked):

```bash
cd app
CONFIG_DIR=../config DATA_DIR=../data python dryrun.py
CONFIG_DIR=../config DATA_DIR=../data python -m pytest -q
```

The 181 tests also run on GitHub on every push.

A one-off research lookup from the command line:

```bash
cd app
python -m src.research.engine <ip|domain|url|hash>
```

## Sample output

A `/research` lookup on `156.234.211.156`, a Cobalt Strike command-and-control server listed on ThreatFox. This run used the repo's recorded abuse.ch responses and had its AI budget set to $0, so it also shows the spend cap at work: the model was never called, and the report still carries the evidence. The full file is in [`docs/sample-research-report.md`](docs/sample-research-report.md).

````markdown
- **Status:** CAPPED
- **Sources queried:** threatfox, urlhaus, feodo
- **Sources with data:** threatfox
- **Synthesis cost:** $0.0000

## Analyst brief

> _Note: Run budget too low for synthesis; gathered evidence only._

## Evidence appendix (raw OSINT summaries)

### threatfox — FOUND
```json
{
  "status": "ok",
  "count": 1,
  "iocs": [
    {
      "ioc": "156.234.211.156:7661",
      "ioc_type": "ip:port",
      "threat_type": "botnet_cc",
      "malware": "Cobalt Strike",
      "confidence_level": 50,
      "first_seen": "2026-05-30 07:04:47 UTC",
      "tags": ["138195", "c2", "censys", "Cobalt Strike"]
    }
  ]
}
```

### urlhaus — no results

### feodo — no results
````

When the budget allows, the "Analyst brief" section holds a short cited write-up from the model in place of the note.

## Layout

- `app/src/` – the pipeline: `ingest`, `filters`, `triage`, `pipeline`, `routing`, `telegram`, `db`, `main`
- `app/src/research/` – the on-demand research engine and its feed connectors
- `app/tests/` – pytest suite (181 tests) with recorded feed responses as fixtures
- `docs/` – sample output
- `config/` – feeds, keywords, routing map and analyst context
- `docker-compose.yml`, `app/Dockerfile` – container setup

## Built with

Python 3.12, httpx, feedparser, trafilatura, APScheduler, SQLite, the Anthropic API, the Telegram Bot API and Docker. I designed and directed it, and wrote the code with Claude Code as my pair programmer.
