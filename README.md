# Squid egress guard

Most home servers check who comes in. This one also checks what goes out: a Debian server and its containers reach
the internet only through a Squid proxy, which refuses known malicious sites. Once a day, an n8n workflow explains
what was blocked, with an AI model that runs at home.

I run the original of this setup on my own server. This is a cleaned-up version of it, with a new n8n part.

```mermaid
flowchart LR
    S[Server and containers] --> Q
    L[Laptop, phone] --> Q
    Q[Squid<br>block list and log] -->|allowed| I((Internet))
    S -. direct access blocked .-x I
    Q -->|log| G[egress-guard]
    G -->|numbers only| P[Push message]
    G -->|blocked sites| N[n8n: rate and explain]
    N <--> O[Local model<br>Ollama]
    N -->|report| G
```

## What it does

| Step | Result |
|---|---|
| `server` | Squid logs which site each device contacts. It decrypts nothing and stores no paths. Unknown devices are refused |
| `clients` | `apt` and Docker downloads go through Squid |
| `blocklist` | Refuses the sites on the [HaGeZi threat list](https://github.com/hagezi/dns-blocklists), about 870,000. Updated every night; a broken download is rejected and the old list stays |
| `alerts` | Push message through [ntfy](https://ntfy.sh) when a device asks for such a site. It contains numbers, never site names |
| `n8n` | A daily report: which device needs a look, and why |
| `lock` | Blocks every direct way out with nftables. **Undoes itself after 10 minutes** unless you confirm it |

## Install

You need Debian 13, root rights, a fixed address for the server and a DNS server in your network, usually the router. For the steps `clients` and `n8n`, install
Docker first: `apt-get install docker.io docker-compose`. The explanations need [Ollama](https://ollama.com) on a
computer in your network; without it, the report comes without them.

```bash
cp egress-guard.conf.example egress-guard.conf    # then fill in your addresses
sudo ./install.sh server --dry-run                # shows every step, changes nothing
sudo ./install.sh server
sudo ./install.sh blocklist
sudo ./install.sh clients
sudo ./install.sh n8n
sudo ./install.sh alerts
sudo ./install.sh lock
```

Now open a **second** SSH session. If that works, confirm with `sudo ./install.sh lock-keep`. If it does not, wait:
the lock is gone after 10 minutes.

On a laptop or phone, enter the server's address and port 3128 as proxy. The first visitor of n8n creates the owner
account, so open it right after the step `n8n`: `ssh -L 5678:127.0.0.1:5678 your-server`, then
<http://localhost:5678>.

`sudo ./install.sh remove` undoes all steps. Squid itself, the logs and the n8n data stay.

## Everyday use

```bash
sudo egress-guard check example.com          # is it blocked, and by what?
sudo egress-guard block example.com laptop   # block a site for one device, or for all without a name
sudo egress-guard unblock example.com laptop # take it back
sudo egress-guard allow example.com          # exception for a site on the malicious list, asks for a second yes
sudo egress-guard report                     # sites per device, today
```

**[ADMIN.md](ADMIN.md)** is the short guide for everything else: a site does not open, a push message arrived, a new
device, no internet.

## How the n8n workflow decides

**Rules decide, AI explains.** The [rules](n8n/check-input.js) are a few lines of code: a request from the server or
a container needs a look, because nobody surfs there. So does a site that is requested in three or more different
hours, because a program that calls home comes back. The model only writes the text below. It cannot remove or
re-rate an entry, and the report is complete without it. n8n cannot allow or block a site either: that takes a person
with `sudo` on the server.

Site names can be chosen by an attacker, so they never reach the model as they were requested. It only sees the
matching entry of the block list.

## What it does not do

- It sees names, not content. Malware on a site that is not on the list gets through.
- Laptops and phones are only covered while they use the proxy. The lock works on the server and its containers.
- Programs that cannot use a proxy lose their internet access on the server. Time sync still works directly,
  ping to the internet does not, and DNS works only with a server in the home network. `lock` checks that first.
- Whoever has root rights on the server can switch everything off.
- Squid itself is not confined by AppArmor: Debian 13 ships that profile switched off.
- If Squid stops, the server has no internet. `sudo ./install.sh lock-off` opens the direct way again.
- The log shows which device contacted which site. It is kept for 30 days. Tell the people who use your network.

## Tests

```bash
python3 -m unittest discover tests                # the program and the workflow code, in seconds
sudo THROWAWAY=yes tests/end-to-end.sh            # every step for real; only on a throwaway machine
```

The second one builds a small home network with a laptop, a stranger, a router and a model server. It checks, for
example, that a container cannot get out directly, that the lock undoes itself and that the push message names no
site. The last run was in a fresh virtual machine with Debian 13.

Checked by hand there as well: after a restart, the lock, Squid, n8n and the time sync came back on their own, and a real
model (Qwen3 8B in Ollama) wrote the explanation.

## How it was built

Written with Claude Code, then reviewed by OpenAI Codex. I decided what it may and may not do.

Not affiliated with Squid, n8n, HaGeZi, ntfy or Ollama. The block list is downloaded from its project and is not part
of this repository. [MIT License](LICENSE).
