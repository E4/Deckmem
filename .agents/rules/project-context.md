---
trigger: always_on
description: Project map and conventions for Deckmem (Go web UI wrapping scanmem). Read before changing code.
---

# Deckmem – Project Context

Deckmem is a **single static Go binary** (`CGO_ENABLED=0`, standard library only, no third-party modules) that serves a mobile-first HTTPS web UI. The UI drives the Linux `scanmem` CLI so the user can scan and edit game memory on a Steam Deck from a phone over LAN. The frontend is embedded with `//go:embed static`.

Hard constraints (from the original spec; do not break them):
- **No third-party Go dependencies.** `go.mod` declares `module deckmem`, `go 1.22`; the toolchain in use is Go 1.23.
- **No frontend frameworks, npm, bundlers or CDN links.** Everything is vanilla HTML/CSS/ES6 in one file and must work offline.
- **Target runtime:** SteamOS (Arch), an unprivileged `memserver` systemd user that has passwordless `sudo` **only** for `/usr/bin/scanmem`.
- **Mobile UX:** dark theme, every touch target at least 48px tall.

## File map

| File | Responsibility |
|---|---|
| `main.go` | `Config` struct with flags + env (`envOr/envBool/envInt/envDuration`); `loadConfig`; `loadOrCreatePassword` (generated password persisted to `deckmem.pass`, 0600); `main()` (cert → cheat store → manager → `App.routes()` → `http.Server` with timeouts → `signal.NotifyContext` for SIGINT/SIGTERM → `mgr.CloseAll()` then `srv.Shutdown`); `printBanner`; `handshakeNoiseFilter` (drops "TLS handshake error" log spam); `//go:embed static` → `staticFiles`; `var version`, which can be overridden via `-ldflags -X main.version=...`. |
| `tls.go` | `ensureCert` (load if both files exist, error if only one exists, else `generateCert`); `generateCert` (RSA 2048, 10-year validity, SANs: localhost, hostname, hostname.local, 127.0.0.1, LAN IPv4s); `lanIPv4s()`; `fingerprint()` (SHA-256); `writeFileAtomic` (temp file + rename; used everywhere files are written). |
| `scanmem.go` | Core engine. `ScanSession` (one persistent scanmem child process); `startSession`; `buildArgv` (`[stdbuf -oL -eL] [sudo -n] <scanmem> -p <pid>`); `readLoop`; `readUntilPrompt`; `cleanOutput`; `makeResult`; `Exec`; `Close`; `Info`. `Manager` (`Create`, `StartEphemeral`, `Get`, `FindByPID`, `List`, `Remove`, `CloseAll`). `acquirePID` (global per-PID lock registry `pidLocks`). `sanitizeCommand` + `blockedCommands`. `parseList` + `listRe`. Types: `Result`, `ListEntry`, `SessionInfo`. Errors: `ErrSessionDead`, `ErrTimeout`, `ErrBusy`, `ErrTooMany`, `ErrShutdown`. |
| `procs.go` | `/proc` scanning: `listProcesses()` (games only), `isGamePID(pid)`, `classify` (game/hidden heuristics), `displayName` (prefers the Wine `.exe` basename from argv[0] because `comm` is truncated to 15 chars), `processName`, `pidExists`. Tunable lists: `systemNames`, `systemPrefixes`, `wineHelpers`, `launcherMarkers`. |
| `cheats.go` | `CheatStore` (mutex-guarded, JSON on disk) with `List/Get/Upsert/Delete/SetLastValue`; on-disk format `cheatFile{version, games: map[process][]Cheat}`; `validWriteTypes` (i8, i16, i32, i64, f32, f64, bytearray, string); `normalizeAddress` (lowercase hex, no `0x`, leading zeros stripped); `validateValue`. |
| `handlers.go` | `App{cfg, mgr, cheats}`; `routes()` (Go 1.22 `ServeMux` method patterns); middleware chain `securityHeaders(basicAuth(sameOrigin(mux)))`; JSON helpers `writeJSON/writeError/decodeJSON` (64 KB limit); `statusFor(err)` maps engine errors to HTTP codes; every API handler. |
| `static/index.html` | The **entire frontend** (CSS in `<style>`, JS in `<script>`). See "Frontend" below. |
| `scanmem_test.go` | `TestMain` doubles as a **fake scanmem REPL** when `DECKMEM_FAKE_SCANMEM=1` (`fakeScanmem()`). Tests cover the session lifecycle, timeout recovery, list parsing, the prompt regex, the sanitizer, classify, the cheat store and cert generation. `testConfig(t)` points `ScanmemPath` at `os.Args[0]`. |
| `handlers_test.go` | `httptest` tests for auth, routing (including the `/` vs `/api/` mux-conflict regression), the CSRF/content-type checks and the full session HTTP flow against the fake scanmem. |
| `tools/target/main.go` | Tiny fake "game" (int32 health, float32 ammo; press Enter to change them) for manual testing with real scanmem. |
| `deploy/deckmem.service` | systemd unit (`User=memserver`, `WorkingDirectory=/var/lib/deckmem`, `EnvironmentFile=-/etc/deckmem.env`, `KillMode=mixed`). **`NoNewPrivileges` must stay off** or sudo breaks. |
| `deploy/sudoers-deckmem` | `memserver ALL=(root) NOPASSWD: /usr/bin/scanmem` |
| `Makefile` | `build` (linux/amd64, trimpath, ldflags), `test`, `vet`, `run`, `target`, `clean`, `install`. |
| `README.md` | User-facing docs: config table, Steam Deck install, API table, local testing. **Keep it in sync** when you change flags, endpoints or behavior. |

Runtime files written to the working directory (all in `.gitignore`): `cert.pem`, `key.pem` (0600), `deckmem.pass` (0600), `cheats.json`, plus the `deckmem` and `target` binaries.

## Configuration (flag / env / default)

`-listen` `DECKMEM_LISTEN` `:8443` · `-cert` `DECKMEM_CERT` `cert.pem` · `-key` `DECKMEM_KEY` `key.pem` · `-scanmem` `DECKMEM_SCANMEM` `/usr/bin/scanmem` · `-sudo` `DECKMEM_SUDO` `true` (forced off when euid==0) · `-stdbuf` `DECKMEM_STDBUF` `true` · `-cheats` `DECKMEM_CHEATS` `cheats.json` · `-password-file` `DECKMEM_PASS_FILE` `deckmem.pass` · `-timeout` `DECKMEM_TIMEOUT` `120s` (minimum 5s) · `-max-sessions` `DECKMEM_MAX_SESSIONS` `8` · env only: `DECKMEM_USER` (`deck`), `DECKMEM_PASS` (generated if unset). Flags win over env. Adding an option means updating `Config`, `loadConfig`, the README table and possibly `printBanner`.

## How the scanmem integration works (read before touching `scanmem.go`)

- **I/O:** stdout and stderr share **one `os.Pipe`** (preserves ordering). `readLoop` pushes chunks into `s.out` (a buffered channel), which keeps the child from blocking on a full pipe. `cmd.Wait()` runs in its own goroutine and closes `s.done`.
- **Prompt detection:** `readUntilPrompt` accumulates output into `s.buf`, runs `cleanOutput` (strips ANSI codes, CR and control chars), and finishes when `promptRe` = `(?:^|\n)(\d*)> ?$` matches at the **end** of the buffer. The number becomes the match count. If it is missing, the fallback is `matchesRe` ("we currently have N matches"), then the previous count. Lines starting with `error:` go into `Result.Errors`. An echoed command line is stripped in `makeResult`.
- **The `stdbuf` caveat:** `sudo` strips `LD_PRELOAD`, so `stdbuf` placed before `sudo` does not actually reach scanmem. It still works because readline flushes stdout when it prints the prompt. Do not "fix" this by putting stdbuf inside sudo: the sudoers rule only allows `/usr/bin/scanmem`.
- **Concurrency:**
  - `s.sem` (a capacity-1 channel) serializes commands per session.
  - `acquirePID` (global registry `pidLocks`) keeps two sessions on the same PID from scanning (ptracing) at once.
  - The lock waits honor the request context (`lockWait` = 15s in handlers). Once a command has been written, it is **not** cancelled by the client disconnecting; it runs to the prompt or the timeout, so the output stream stays in sync.
- **Timeouts:** on `ErrTimeout`, `s.pending=true`. The next `Exec` first drains to a prompt (`drainTimeout` 5s) and returns `ErrBusy` if the old command is still running.
- **Death:** if the reader channel closes, the result is `ErrSessionDead`, which the API reports as HTTP 410. `SessionInfo.TargetAlive` separately reports whether the game PID still exists (scanmem itself does not exit when the game does).
- **Close:** `exit\n` + stdin EOF → wait 2s → SIGTERM (sudo relays it) → wait 3s → SIGKILL. Afterwards `s.out` keeps being drained so the reader goroutine never leaks. Root-owned scanmem cannot be signalled directly by the unprivileged user, which is why the signal goes to sudo.
- **Security:** `sanitizeCommand` rejects empty or very long commands, `\r\n\x00`, a leading `!`, and the `blockedCommands` list (`shell`, `dump` = root shell / root file write; `watch` = never returns; `pid` = breaks the session model; `exit/quit/q`). Keep this list if you add raw-command features.

## REST API (all behind Basic Auth; POST requires `Content-Type: application/json`)

| Route | Handler | Notes |
|---|---|---|
| `GET /api/processes` | `handleProcesses` | `[]ProcInfo{pid,name,cmd,memPercent,rssMB,isGame}`; games only (`isGame && !hidden`), max 80 |
| `GET /api/sessions` | `handleListSessions` | `[]SessionInfo` |
| `POST /api/sessions` `{pid,name}` | `handleCreateSession` | 201 with `SessionInfo` + `output`; rejects non-game PIDs with 403; on failure, `{error, output}` |
| `DELETE /api/sessions/{id}` | `handleDeleteSession` | 204 |
| `POST /api/sessions/{id}/cmd` `{command}` | `handleSessionCmd` | `cmdResp` = `Result` + `alive` + `error`; `parsedList` is non-null only for `list` |
| `GET /api/cheats[?process=]` | `handleListCheats` | flat `[]Cheat` |
| `POST /api/cheats` | `handleSaveCheat` | upsert (an existing `id` updates that entry) |
| `DELETE /api/cheats/{id}` | `handleDeleteCheat` | 204 |
| `POST /api/cheats/{id}/write` `{pid,value}` | `handleWriteCheat` | sends `write <type> <addr> <value>` through `FindByPID`, or a short-lived session from `StartEphemeral`; updates `lastValue` |
| `/` (GET/HEAD only) | file server over the embedded `static/` | other methods get 405 |
| `/api/*` (anything else) | | 404 JSON |

Error → status mapping lives in `statusFor`: dead=410, timeout=504, busy/deadline=409, too many/shutdown=503, everything else=502.

**Mux gotcha:** `"GET /"` conflicts with `"/api/"` in Go 1.22+ (panics at startup). That is why `/` is registered without a method and checks the method inside the handler.

## Frontend (`static/index.html`)

- **Global `state`:**
  - `procs`, `selectedPid` (persisted in `localStorage` as `dm.pid`)
  - `sessions`, `activeId` (persisted as `dm.active`)
  - `per[id]` = `{log, list, busy}`, the per-tab client state
  - `cheats`, `cheatScopeGame`, `view`
- **Helpers:** `h(tag, attrs, ...kids)` is a DOM builder and must be used instead of `innerHTML`, so nothing renders unescaped. `api(method, path, body)` throws an Error carrying `.status` and `.data`. Notifications go through `toast(msg, kind)`.
- **Command flow:** `runCmd(cmd, {quiet, noAutoList, keepResults})` posts to `/cmd`, updates the match count, data type and log, then **auto-runs `list` when 0 < matches ≤ `AUTO_LIST_MAX` (50)**. `refreshAllResults` and `refreshOneResult` run `update` + `list` to reload updated values for displayed results.
- **Rendering:** `renderAll` → `renderTabs`, `renderHeader` (PID badge), `renderScan` (disables `.scanctl` controls while busy or dead), `renderLog`. Matches are rendered by `renderMatch` (Set → `set idx=val`, ⟳ → `refreshOneResult`, ★ → `openCheatDialog`); cheats by `renderCheats` (Write → `writeCheat`).
- **Dialogs:** `<dialog id="newDlg">` (new scan) and `<dialog id="cheatDlg">` (save/edit cheat), both handled in their `close` events.
- **Scan controls:**
  - Relative scan buttons use `data-cmd` attributes; the console quick buttons use `data-raw`.
  - The data-type `<select>` sends `option scan_data_type <v>`. The UI's "float" is `float32` and "double" is `float64`, because scanmem has no `double` type.
  - Exact scans with the string type send `" <text>`.
  - `guessWriteType` maps the session data type or the list flags (`I32`, `F32`, …) to `write` types.
- **CSP** (set in `securityHeaders`) allows inline script/style only from `'self'`. Do not add external resources.

## Build, test, run

```sh
CGO_ENABLED=0 go build -o deckmem .     # or: make build
go vet ./... && CGO_ENABLED=0 go test -count=1 ./...
```

**Agent environment notes (this Windows workstation):**
- Go is **not** installed on Windows. Use **WSL** (Go 1.23.4 at `/usr/local/go/bin`), for example: `wsl -e bash -lc "cd /mnt/c/Users/Emre/Experiment/Deckmem && go vet ./... && CGO_ENABLED=0 go test -count=1 ./..."`. A non-login `bash` will not have `go` on `PATH`; use `-lc` or export the PATH.
- PowerShell expands `$var` and `$(...)` inside double-quoted `wsl` command lines. For anything with shell variables, write a `.sh` script and run it with `wsl -e bash /mnt/c/.../script.sh`.
- Sandboxed commands may fail with "sandbox configuration error"; WSL commands so far have needed to run outside the sandbox (with the user's approval).
- Smoke-testing the server: start it with `DECKMEM_PASS=secret ./deckmem -listen 127.0.0.1:18443 -sudo=false` in a temp dir, then run `curl -sk -u deck:secret ...` from the same script, then `kill -INT`.
- Real scanmem / Steam Deck behavior has **not** been verified. Only the fake REPL has. Prompt detection on real scanmem with a piped stdin is the main assumption to check first if sessions hang or time out.

## Conventions

- Run `gofmt` on everything; keep `go vet` clean. Wrap errors with `%w`; use sentinel errors plus `errors.Is` for HTTP mapping.
- Write files only through `writeFileAtomic`. Use 0600 for secrets.
- Add a unit test for any new parser or heuristic, and an `httptest` case for any new route (in `handlers_test.go`).
- Update `README.md` (config table, API table) and this file whenever files, routes, flags or core behavior change.
