# Deckmem

Deckmem is a single static Go binary that lets you use [`scanmem`](https://github.com/scanmem/scanmem) from your phone's browser over HTTPS on your LAN. You can find and edit game memory on a Steam Deck (SteamOS / Arch) while the game keeps running on the Deck.

* Pure Go, standard library only, `CGO_ENABLED=0`. The frontend is embedded with `//go:embed`.
* Generates its own self-signed TLS certificate, with SANs for `127.0.0.1`, `localhost`, your LAN IPs and `<hostname>.local`.
* Uses HTTP Basic Auth. Each scan tab gets its own `scanmem` process, and tabs never ptrace the same PID at the same time.
* Mobile-first, dark-mode UI with no frameworks or CDNs. It works fully offline.

## Repository layout

```
go.mod
main.go            config (flags/env), auth password, server lifecycle, signal handling
tls.go             self-signed certificate generation / loading
scanmem.go         ScanSession (child process + prompt parser), Manager, command sanitizer
procs.go           /proc process discovery and game heuristics
cheats.go          cheats.json store
handlers.go        REST API, Basic Auth, CSRF/same-origin + security headers
static/index.html  the whole frontend (HTML + CSS + JS)
scanmem_test.go    unit tests (includes a fake scanmem REPL)
tools/target/      tiny fake "game" for practising scans
deploy/            systemd unit and sudoers drop-in
Makefile
```

## Build

```sh
CGO_ENABLED=0 go build -o deckmem .          # or: make build  (adds -trimpath, strips symbols)
go test ./...                                # or: make test
```

You can cross-compile from any OS. For example, from Windows or WSL: `GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -o deckmem .`

## Configuration

| Flag | Env | Default | Purpose |
|---|---|---|---|
| `-listen` | `DECKMEM_LISTEN` | `:8443` | listen address |
| `-cert` / `-key` | `DECKMEM_CERT` / `DECKMEM_KEY` | `cert.pem` / `key.pem` | TLS files (created if both are missing) |
| `-scanmem` | `DECKMEM_SCANMEM` | `/usr/bin/scanmem` | scanmem binary |
| `-sudo` | `DECKMEM_SUDO` | `true` | run `sudo -n scanmem` (turned off automatically when running as root) |
| `-stdbuf` | `DECKMEM_STDBUF` | `true` | wrap with `stdbuf -oL -eL` if it is installed |
| `-cheats` | `DECKMEM_CHEATS` | `cheats.json` | saved addresses |
| `-timeout` | `DECKMEM_TIMEOUT` | `120s` | maximum wait for one scanmem command |
| `-max-sessions` | `DECKMEM_MAX_SESSIONS` | `8` | maximum number of concurrent scan tabs |
| `-password-file` | `DECKMEM_PASS_FILE` | `deckmem.pass` | where a generated password is stored |
| – | `DECKMEM_USER` / `DECKMEM_PASS` | `deck` / generated | Basic Auth credentials |

If `DECKMEM_PASS` is not set, Deckmem generates a random 20-character password on first boot, saves it with mode 0600 to `deckmem.pass`, and logs the filename (not the password itself). Later starts reuse that file. Under systemd, read it with `sudo cat /var/lib/deckmem/deckmem.pass`.

## Install on the Steam Deck

SteamOS keeps `/usr` read-only, so Deckmem installs to `/var/lib/deckmem`, which survives updates.

```sh
# 1. scanmem (SteamOS updates can wipe pacman installs; repeat after major updates)
sudo steamos-readonly disable
sudo pacman-key --init && sudo pacman-key --populate archlinux holo
sudo pacman -S scanmem
sudo steamos-readonly enable

# 2. service user
sudo useradd --system --home-dir /var/lib/deckmem --shell /usr/bin/nologin memserver

# 3. binary + unit + sudoers (built on any machine, copied over)
sudo install -d -o memserver -g memserver -m 0750 /var/lib/deckmem
sudo install -m 0755 deckmem /var/lib/deckmem/deckmem
sudo install -m 0644 deploy/deckmem.service /etc/systemd/system/deckmem.service
sudo install -m 0440 deploy/sudoers-deckmem /etc/sudoers.d/deckmem
sudo visudo -cf /etc/sudoers.d/deckmem

# 4. optional credentials
echo 'DECKMEM_PASS=choose-something-long' | sudo tee /etc/deckmem.env && sudo chmod 600 /etc/deckmem.env

sudo systemctl daemon-reload
sudo systemctl enable --now deckmem
journalctl -u deckmem -f        # shows URLs, cert fingerprint and password file path
```

On your phone, open `https://<deck-ip>:8443/`. The browser will warn about the self-signed certificate. Check that the SHA-256 fingerprint matches the one in the log, then accept it. If the Deck's IP changes, delete `cert.pem` and `key.pem` and restart to regenerate them with the new SANs.

> Apple devices only fully trust certificates valid for 825 days or less. With the 10-year cert you have to accept the warning in Safari instead of installing the cert as a trusted profile.

## Using it

1. Pick the game in the top dropdown. Only likely games are shown (Proton `.exe` processes and binaries under `steamapps/common`), and non-game processes cannot be attached.
2. Tap **+ New Scan** and name it, e.g. "Health". Each tab is an independent `scanmem` process, so "Health" and "Ammo" can be narrowed separately.
3. Pick the data type, enter the value you see in the game and tap **Exact Scan**. Change the value in the game and scan again. For unknown values, use **Snapshot** and then **Increased**, **Decreased**, **Changed** or **Unchanged**.
4. Once there are 50 matches or fewer, they show up as cards. **Set** writes `set <idx>=<val>`, **⟳** refreshes a single result (or **⟳ Refresh** in the Results header refreshes all listed values) via `update` + `list`, and ★ saves the address to the cheat table.
5. On the **Cheats** tab, one tap re-writes saved addresses through `write <type> <addr> <value>`. Addresses usually change when the game restarts (ASLR, heap layout), so expect to re-scan after a restart.
6. **Console** shows the raw scanmem output and accepts any command.

Type mapping: the UI's `float` sends `option scan_data_type float32`, and `double` sends `float64`.

## How the scanmem integration works

* Each session starts `[stdbuf -oL -eL] sudo -n /usr/bin/scanmem -p <pid>`. stdout and stderr share one OS pipe, so their order is preserved. A reader goroutine drains the pipe continuously, so scanmem never blocks on a full pipe buffer. `sudo` strips `LD_PRELOAD`, which means `stdbuf` does not reach scanmem through sudo. This is fine in practice because readline flushes stdout every time it prints the prompt, and Deckmem only waits for the prompt.
* A command finishes when the cleaned output (ANSI codes and CRs removed) ends with the prompt `> ` or `N> `. `N` becomes the match count. As a fallback, the count is read from the `we currently have N matches` line. Lines starting with `error:` are returned in `errors`.
* Each command is bounded by `-timeout`. After a timeout, the session drains any late output before accepting the next command. If scanmem dies (game exited, sudo refused), the session is marked dead and the API returns `410 Gone`.
* Commands run one at a time per session. A global PID lock registry also stops two sessions on the same PID from scanning at once.
* On `SIGINT`/`SIGTERM`, or when a tab is closed, each child is stopped in stages: `exit` plus stdin EOF first, then SIGTERM (sudo relays it to scanmem), then SIGKILL.
* The API refuses `shell`, `dump`, `watch`, `pid` and `exit`/`quit`, and rejects any command containing newlines. scanmem runs as root, so `shell` or `dump` would otherwise be a root shell or an arbitrary file write.

## REST API

All endpoints need Basic Auth. POST bodies must be `application/json`.

| Method | Path | Body / notes |
|---|---|---|
| GET | `/api/processes` | `[{pid,name,cmd,memPercent,rssMB,isGame}]` (likely games only) |
| POST | `/api/sessions` | `{"pid":123,"name":"Health"}` → `{id,pid,name,process,matches,dataType,alive,output,…}` |
| GET | `/api/sessions` | list of sessions with match counts |
| DELETE | `/api/sessions/{id}` | kills that scanmem child |
| POST | `/api/sessions/{id}/cmd` | `{"command":"100"}` → `{matches,output,errors,parsedList,durationMs,alive}`. `parsedList` is filled for `list`: `[{index,address,value,type,region}]` |
| GET | `/api/cheats[?process=Game.exe]` | saved addresses |
| POST | `/api/cheats` | `{label,address,type,lastValue,process[,id]}` (`type` ∈ i8,i16,i32,i64,f32,f64,string,bytearray). An existing `id` updates that entry |
| DELETE | `/api/cheats/{id}` | |
| POST | `/api/cheats/{id}/write` | `{"pid":123,"value":"999"}` writes through an existing session on that PID, or a short-lived one |

Example:

```sh
curl -k -u deck:PASS https://127.0.0.1:8443/api/processes
curl -k -u deck:PASS -H 'Content-Type: application/json' -d '{"pid":4242,"name":"HP"}' https://127.0.0.1:8443/api/sessions
```

## Local testing (any Linux box or WSL)

```sh
make test                         # unit tests, using a fake scanmem
make build target
./target                          # terminal 1: prints its PID; Enter changes values
sudo ./deckmem                    # terminal 2: as root, sudo is skipped automatically
# or unprivileged with a sudoers rule like the one in deploy/sudoers-deckmem
```

Open `https://localhost:8443/`, select `target`, start a scan with type `int32`, scan `100`, press Enter in the target terminal, scan `93`, and so on.
