# MG Network Scanner — Elite Edition

A dark, Kali-themed desktop GUI (Tkinter) that wraps `nmap` with a tabbed interface: scan configuration, live output with syntax highlighting, scan history, a port/CVSS vulnerability reference, a scan-comparison diff tool, extra network utilities, and an optional AI assistant tab for interpreting results.

/home/kali/network_scanner_project/MG.png

## ⚠️ Authorized use only

This tool wraps `nmap` and performs active network scanning. **Only scan networks and hosts you own or have explicit written permission to test.** Unauthorized scanning may be illegal in your jurisdiction. This project is intended for security professionals, students, and hobbyists working in their own lab/home network or under an authorized engagement.

## Features

- **Scanner tab** — full nmap frontend: scan type (SYN/Connect/UDP/ACK/Window/Null), timing template, port ranges, custom NSE scripts, service/OS detection, and one-click presets (Quick / Full / Stealth / Ping)
- **Live terminal output** with syntax highlighting for open/closed/filtered ports and script output
- **History tab** — every scan is logged with timestamp, duration, and open-port count; click any entry to view full output
- **Vulnerabilities tab** — a built-in CVSS-tagged reference for ~20 common ports, with live search, plus automatic threat analysis of your last scan's open ports
- **Compare tab** — diff two scans (paste manually or load from history) to see newly opened, newly closed, and unchanged ports
- **Tools tab** — ping sweep, port/service resolver, Fernet file encryption, external Python script launcher, CIDR host-list expansion, keyboard shortcut reference
- **AI Agent tab** — optional chat assistant (OpenAI-compatible API) for analyzing scan output, suggesting follow-up commands, and drafting report sections. Supports OpenRouter (free-tier models), Google Gemini (free tier), local Ollama (no key needed), or Anthropic
- **Export** — save results as `.txt`/`.json`, or generate a styled standalone HTML report
- **Periodic scanning**, sound alerts, auto-save, and keyboard shortcuts (F5 scan, F6 stop, Ctrl+S save, Ctrl+H HTML report)

## Requirements

- **Linux** (developed/tested on Kali Linux) — uses `nmap` and system `ping` as subprocesses
- **Python 3.9+**
- **`nmap`** installed and on your `PATH`:
  ```bash
  sudo apt install nmap
  ```
- **`python3-tk`** (Tkinter is not installable via pip on most distros):
  ```bash
  sudo apt install python3-tk
  ```
- Python packages — see [`requirements.txt`](requirements.txt)

## Installation

```bash
git clone https://github.com/<your-username>/mg-network-scanner.git
cd mg-network-scanner
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

## Usage

```bash
python3 mg_n.py
```

Some scan types (e.g. `-sS` Stealth SYN, OS detection `-O`) require raw socket access and must be run with elevated privileges:

```bash
sudo -E venv/bin/python3 mg_n.py
```

(`-E` preserves your venv's environment variables when running under `sudo`.)

### AI Agent tab (optional)

The AI tab talks to any OpenAI-compatible chat completions endpoint. Pick a provider in the dropdown and paste an API key (not needed for local Ollama):

| Provider | Free tier? | Where to get a key |
|---|---|---|
| OpenRouter | Yes (select free models) | openrouter.ai → API Keys |
| Google Gemini | Yes (1500 req/day) | aistudio.google.com → Get API Key |
| Ollama (local) | Yes, fully local | `ollama serve` then `ollama pull llama3.2` |
| Anthropic | Paid | console.anthropic.com → API Keys |

API keys are kept in memory only for the current session and are never written to disk by this tool.

## Known limitations

- File encryption (Tools tab) derives its key from a plain SHA-256 hash of the password with no salt or key-stretching (no PBKDF2/Argon2). It's fine for casual local file obfuscation but shouldn't be relied on for protecting sensitive data — happy to upgrade this to PBKDF2 with a random salt if you want stronger guarantees.
- Streaming token-usage reporting in the AI tab depends on the provider returning `usage` data on stream chunks; not all providers/models populate this, so token counts may show as "not reported."
- Windows is not supported (relies on POSIX `ping` flags and Unix-style subprocess behavior).

## License

[MIT](LICENSE)
