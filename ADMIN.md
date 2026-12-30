# Everyday administration

All commands run on the server. After a change, Squid needs about 5 seconds to load its lists.

## A site does not open

**1. Ask why:**

```bash
sudo egress-guard check example.com
```

**2. Act on the answer:**

| Answer | What to do |
|---|---|
| `blocked by you for ...` | `sudo egress-guard unblock example.com`, with the device name at the end if one is shown |
| `on the list of malicious sites: ...` | Check the site first, for example on [virustotal.com](https://www.virustotal.com). Only if you are sure that it is a mistake: `sudo egress-guard allow example.com --sure` |
| `not blocked` | The block list is not the reason. See [Something else is wrong](#something-else-is-wrong) |

An exception applies to all devices and all subdomains. Allow the exact name you need (`files.example.com`), not the
whole domain. Take it back when you no longer need it: `sudo egress-guard disallow example.com`.

## Block a site

```bash
sudo egress-guard block example.com            # for all devices
sudo egress-guard block example.com laptop     # for one device
sudo egress-guard unblock example.com laptop   # take it back
sudo egress-guard rules                        # everything you blocked or allowed
```

Subdomains are included. `laptop` is a name from `DEVICES` in `egress-guard.conf`; `server`, `container` and `all` work
too. Your own block always wins, also over an exception.

If Squid does not accept a rule, the command says so and changes nothing.

## A push message arrived

```bash
sudo egress-guard blocked                      # which device, which site
sudo ls /var/lib/egress-guard/reports          # daily reports from n8n
```

- **One hit from a laptop or phone:** usually an advert or a link. It was blocked, nothing to do.
- **Hits from the server or a container:** find out which program it was. Nobody surfs there.
- **The same site again and again:** a program calls home. Look for new apps or browser extensions on that device.

n8n can only report. It cannot allow or block anything, so a mistake of the model cannot open a way out.

## Add a device

Add it to `DEVICES` in `egress-guard.conf`, then run `sudo ./install.sh server`. Give it a fixed address in your
router, because it is recognised by its address.

## Something else is wrong

| Problem | Command |
|---|---|
| Is Squid running? | `systemctl status squid` |
| What does Squid say about its settings? | `sudo squid -k parse` |
| What was tried around the proxy? | `sudo journalctl -k --grep direct-blocked` |
| Is the block list current? | `systemctl list-timers 'egress-guard*'` and `journalctl -u egress-guard-list` |
| The server has no internet and it is urgent | `sudo ./install.sh lock-off` opens the direct way. Close it again with `lock` and `lock-keep` |

## Rules for safe changes

1. Try a step with `--dry-run` first.
2. Keep one SSH session open while you change the lock, and test a new login in a second one.
3. Run `lock-keep` only after that login worked. Otherwise wait: the lock undoes itself.
4. Never publish port 3128 or 5678 in the router. From outside, use a VPN.
5. After an update of Squid, Docker or n8n, check `sudo egress-guard report` once.
