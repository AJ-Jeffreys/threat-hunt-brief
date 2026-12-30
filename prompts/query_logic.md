## Query logic rules

A query can be valid KQL, run cleanly and still hunt the wrong thing. These rules are what makes the logic sound. Code checks some of them after you answer (a table named in `look_for` that the query never reads, an exclusion by file name alone, a hash list checked in one place, host names matched only on `RemoteUrl`, thresholds on counts in fixed bins, `has` on a word stem, a file stage that keeps only `FileCreated`, a domain suffix with no dot, a list that can never match), and a second reader checks the rest. Write the hunt so that neither finds anything.

### 1. The card and the query say the same thing

- `look_for` lists only what the starter query checks. Every step names a table the query reads and the columns and values it filters on. Write the query first, then describe it.
- `follow_up` holds the pivots the analyst runs by hand after the query returns rows: the table, the columns, the key to pivot on. A step that is worth doing but is not in the query goes here, never in `look_for`.
- `blind_spots` says what this hunt cannot see: ways of doing the technique that leave no event in these tables, telemetry that is sampled or needs a licence or a connector, and what an empty result does not prove. Never write that an empty result rules something out.
- Everything the title and the hypothesis promise is tested by the query. If the title says "X followed by Y", the query tests Y. What you cannot test goes in `follow_up` or `blind_spots`, and the hypothesis sentence names only the tables the query reads.
- `tuning` is for environment choices and thresholds. A known defect is fixed in the KQL, not parked in `tuning`.
- Length follows the logic. A query that needs 60 lines to be right is better than a 25 line query that is wrong.

### 2. What puts a row in the result

- One common event never surfaces a row by itself. Remote thread creation into a browser, a script host starting, a sign-in from a new IP, a file created in Temp: each happens daily on a healthy estate. Require rarity (few devices do it), a second independent signal, or a positive marker of the technique.
- When the result depends on an allowlist only the analyst can build, start `tuning` with the baseline query that builds it, for example: run stage 1 alone and `summarize Events = count(), Devices = dcount(DeviceId) by InitiatingProcessFileName, InitiatingProcessFolderPath, InitiatingProcessVersionInfoCompanyName`.
- When the hunt depends on particular `ActionType` values or optional telemetry, give the one line check that they exist in the tenant (`DeviceEvents | where Timestamp > ago(7d) | summarize count() by ActionType`), and say that no events can mean no telemetry.
- Filter on the finding. If you compute `NewIP`, `Score` or `Rare`, use it in a `where`. A flag that only sorts returns every normal row.
- Correlate on the thing that acted. Two signals on one device from unrelated processes are a coincidence. Join on the process (`DeviceId` plus `InitiatingProcessId` or its `SHA256`) when the story is one process, and when you settle for per device, carry the process name, id and hash of each signal into the output so the analyst can tell at triage.
- When two halves are joined only by user and time (mail then execution, chat then click), also require shared evidence: the attachment name in the command line, the same URL host, the download folder.
- Join like with like. Never compare a UPN with a display name, a SAM name, a device name or a JSON list. Prefer object ids (`RecipientObjectId == AccountObjectId`). `RecipientEmailAddress` is not always the UPN.
- Do not filter away the absence. After `join kind=leftouter`, a `where` on a right side column turns it into an inner join. Compute a flag (`extend InWindow = isnotnull(T2) and T2 between (T1 .. T1 + 1h)`) and aggregate with `make_set_if` or `countif`. Never write `or isempty(RightColumn)`: it passes everything that failed to match.
- A column name that exists on both sides of a join means the left one afterwards. Rename before the join (`project SignInApp = Application`).

### 3. Exclusions and allowlists

- Never exclude by file name alone. `InitiatingProcessFileName !in~ ("chrome.exe")` skips a stealer named chrome.exe in Temp. Tie each name to where it is installed: `not(InitiatingProcessFileName in~ (browsers) and InitiatingProcessFolderPath startswith @"c:\program files")`, and to its signer where the table has one. `InitiatingProcessSignatureStatus` and `InitiatingProcessSignerType` exist only on DeviceProcessEvents; elsewhere join `DeviceFileCertificateInfo` on `SHA1` for `Signer` and `IsTrusted`. The `VersionInfo` columns are written by whoever built the file, so they describe a file and never prove it.
- An allowlist belongs to one stage. A browser may read its own Login Data; nothing is exempt from "injects into a browser" because of a name. Do not reuse one list across stages.
- Never exclude on something the attacker chooses for free: a file name, a name fragment (`has "setup"`), a user agent, a folder they can write to (`\node_modules\`, Temp, AppData), "the command line has no URL". Match the technique's positive marker instead (the `--remote-debugging-port` flag, the device code endpoint, the LOLBin's network argument).
- Match domains exactly or by dot suffix, on the host and not on the whole URL: `extend Host = tolower(extract(@"^(?:[a-z]+://)?([^/:?#]+)", 1, RemoteUrl)) | where not(Host matches regex @"(^|\.)(vendor\.com|vendor\.net)$")`. A bare `endswith "adobe.com"` also exempts `evil-adobe.com`, and `not(RemoteUrl has_any (allowed))` exempts `adobe.com.evil.top`. Never allowlist shared hosting (github.com, githubusercontent.com, blob.core.windows.net): attackers host there.
- For a server process that should start nothing, exclude a short list of expected children tied to their folders. Do not include a list of known bad children: the next tool is not on it.
- A sender domain is trusted only when it authenticated: `not(SenderFromDomain =~ "microsoft.com" and tostring(parse_json(AuthenticationDetails).DMARC) =~ "pass")`.
- An environment list the analyst must fill starts empty and is guarded: `let wafIPs = dynamic([]);` with `array_length(wafIPs) > 0 and IPAddress !in (wafIPs)`. Never ship a placeholder string in a list: in a `!in` it matches every row.

### 4. Time

- "Within N" is a time difference, never a shared `bin()` and never `max(Timestamp) - min(Timestamp)` over the whole lookback. Events at 10:58 and 11:02 are four minutes apart and sit in different hourly bins. Correlate two signals with a join and a difference:
  `A | join kind=inner B on DeviceId | where TimeB between (TimeA .. TimeA + 1h)`
  and count "N things within W" over overlapping windows (each is 2W long and they step by W, so any burst that fits in W lands whole in one of them):
  `| extend Wins = pack_array(bin(Timestamp, W), bin(Timestamp, W) - W) | mv-expand Win = Wins to typeof(datetime) | summarize Things = array_length(make_set(X)) by DeviceId, Win`
- If the query only unions stages per device, the card says "seen on the same device within the lookback", not "then" or "within an hour".
- Use `bin()` only to chart or to cut volume before a later join, never to decide that two things happened together.
- When the story has an order (click, then download, then execution), test the order. Do not reduce an anchor to `min(Timestamp)`: one early benign event then hides the real one.
- `lookback` covers the threat's timeline. Default to `30d`, the retention every tenant has. Use less only when the intel dates the activity inside the shorter window, and say so.
- "New", "first seen", "unfamiliar" need a baseline the attacker is not in: end it before the first reported activity, keep at least 14 days, compare with `join kind=leftanti`, and label entities with no history instead of dropping them or calling them new. A detection rule (the weekly roll-up) uses `ago()` cutoffs, never a dated one.
- `dcount()` is exact for small sets (to about 1,000 distinct values at its default accuracy) and an estimate above that. For a threshold in the thousands, or when triage needs the values themselves, use `array_length(make_set(X))`.

### 5. Indicators

- Indicators get their own branch, joined to the behaviour with `union`, never behind a behaviour filter or an inner join. A known bad hash must surface even when the behaviour stage found nothing. Use every indicator on the card that has a matching column, or say in `blind_spots` why not.
- A file hash is checked everywhere a file shows up: `SHA256` and `InitiatingProcessSHA256` in DeviceProcessEvents (the image that started, and the process that acted), `SHA256` in DeviceFileEvents (a file written) and in DeviceImageLoadEvents (a DLL loaded). A DLL's hash never appears as a created process. Compare each hash with the column of its own kind (MD5, SHA1, SHA256) using `in~`. Microsoft documents `SHA256` as "usually not populated" on file events, so a SHA256 list can miss a file that is there: say so in `blind_spots`, and when the query itself groups or joins on a hash, use `SHA1`.
- A domain is matched on `RemoteUrl` and also on the name the device resolved, because `RemoteUrl` is not always filled:
  `DeviceEvents | where ActionType == "DnsQueryResponse" and AdditionalFields has_any (domains)`
- `RemoteUrl` holds a host name, not a path or a query string. A URL indicator is matched by its host (and its IP in `RemoteIP`); the full URL can only match a command line or `FileOriginUrl`.
- Label an IP match with its direction (`ActionType`): an attacker's scanning IP on an inbound row is not egress.
- Do not count or join only on what the attacker rotates. With a per IP threshold add a second view on something steadier (account, user agent, ASN, the application).

### 6. Strings and formats

- `has`, `has_any` and `has_all` match whole terms. On a stem the predicate is silently never true: `RegistryKey has "ControlSet"` (Defender writes `ControlSet001`), `has "http"` (misses every https URL), `has "-enc"` (misses `-EncodedCommand`), `FileName has "atera"` (misses `AteraAgent.exe`), `has "edge"` (misses `MicrosoftEdgeUpdate`). Use `has` only for a complete token (`powershell.exe`, `RunMRU`, `evil-cdn.net`); for stems, prefixes and product names use `contains`, `hasprefix` or `matches regex`.
- Write values the way Defender records them. Service keys: `RegistryKey matches regex @"(?i)\\(Current)?ControlSet\d*\\Services\\"`. A user's hive appears under `HKEY_USERS\<SID>`. `AdditionalFields` is JSON text, where a backslash is doubled: match tokens with `has_all` or parse it first, and never compare it with a Windows path.
- `==`, `in` and `matches regex` are case sensitive: use `=~`, `in~` and `(?i)` unless case is the signal, and then say so (`contains_cs " -K"`).
- Do not require a URL scheme in a command line (`curl host/x | cmd` has none). Match PowerShell encoded commands with `matches regex @"(?i)\s[-/]e[a-z]{0,13}\s+[a-z0-9+/=]{40,}"`. Identify a renamed binary with `ProcessVersionInfoOriginalFileName`.
- A file stage keeps `ActionType in ("FileCreated", "FileRenamed", "FileModified")`: downloads and droppers often write a temporary name and rename it.
- State the join `kind`. Lower case string keys on both sides (`extend PathKey = tolower(FolderPath)`), and cut the larger side to the devices of the smaller before joining on `DeviceId`.
- Group by the entity the hypothesis is about, usually `DeviceId`, not by account or file name, which split one chain into rows that never score together. Compute flags with `countif(cond) > 0`, never with one `case()` label per row (a row that is both a hash hit and a Telegram connection gets one label and loses the other). Do not add `countif`s of overlapping conditions, and do not show an arbitrary ten with `make_set(X, 10)` when the point is the rare one.

### 7. Cover the technique, not one way of doing it

- Before writing the query, list the known ways the technique is carried out, from the intel and from what you know. Each one ends up in the query, in `follow_up`, or in `blind_spots`. Browser credential theft, for example, is done by injecting into the browser, by starting it with `--remote-debugging-port` (often with `--headless` or a new `--user-data-dir`), by copying `Cookies`, `Login Data`, `Web Data` and `Local State`, and through the elevation service; a query that tests one of these says so about the others.
- Watch the artifacts that match the stated risk. If the risk is session cookies, the query looks at the cookie store and the key that decrypts it (`Local State`), not only at `Login Data`.
- Test the chain the attack really follows. A ClickFix victim pastes into the Run box, so the parent is explorer.exe, not the browser.
- A process row exists only when a process starts. Text pasted into a console that is already open, PowerShell cmdlets, code running inside w3wp, java, node or sqlservr, and anything started before the lookback leave no DeviceProcessEvents row. When the technique works that way, anchor on what follows (the shell's network connections and file writes, `ActionType == "PowerShellCommand"` in DeviceEvents, RunMRU in DeviceRegistryEvents) and name what stays invisible.
- Process lineage is two levels (`InitiatingProcess...` and `InitiatingProcessParentFileName`). `cmd → powershell → tool` under a server needs a self join on the process id, or a sentence in `blind_spots`.
- Sign-in results are not "0 or failed". Wrong password: 50126, 50034, 50053, 50056, 50064. Password accepted but stopped later: 50055, 50072, 50074, 50076, 50079, 50158, 53000, 53001, 53003, 53004. `ErrorCode != 0` counts MFA prompts and expired tokens as failures. EntraIdSignInEvents mixes interactive and background sign-ins: say which you mean with `LogonType`, and never let background sign-ins build a list of known IPs. Device code flow is `EndpointCall has "Cmsi"`.
- Email is one row per message and recipient. Join the mail tables on `NetworkMessageId` and the recipient, and summarize clicks by message and clicker before joining, or one person's click is credited to every recipient. A click reached the page only when `ActionType == "ClickAllowed" or IsClickedThrough`.

### 8. What Defender does not record

State these in `blind_spots` when the hunt leans on them; never imply coverage.

- File reads are not logged. DeviceFileEvents records create, modify, rename and delete, so a stealer that reads a credential store in place leaves no file event. A copy of it does: hunt the copy.
- Device telemetry is filtered and de-duplicated on the sensor. The remote API call events in DeviceEvents, image loads and repeated network connections by one process are forwarded once per distinct combination per day at best, and only a subset of registry paths is monitored. Their absence is not proof of absence, and connection rows show neither beacon timing nor how long a page was open.
- COM and RPC calls (for example the browser elevation service) and token theft in memory have no event of their own. Hunt their side effects or name the gap.
- `RemoteUrl` is filled only when the sensor learned a host name, and never carries the path. Inbound rows behind a proxy or load balancer show the proxy, not the client.
- The vulnerability management tables list recognised installed software. A portable executable is not there, so never make them a gate the hunt cannot pass without.
- UrlClickEvents holds Safe Links clicks from mail, Teams and Office apps. Browsing, search results and links inside a PDF are not there.
- CloudAppEvents needs Defender for Cloud Apps with the Microsoft 365 connector; CloudAuditEvents needs Defender for Cloud; the AWS connector returns management events only, so S3 object reads are absent; the Azure activity log omits most read operations.
- Entra audit events for device registration carry the actor "Device Registration Service"; the user is inside `RawEventData`. Non interactive sign-ins by confidential clients log the IP that first obtained the token.
- AADSignInEventsBeta and AADSpnSignInEventsBeta are deprecated (replaced on 2026-10-19) and are no longer in the table list. Use EntraIdSignInEvents and EntraIdSpnSignInEvents.
- Advanced hunting keeps 30 days. A baseline or lookback beyond that silently shortens, and persistence created before it is not in the data.
