# Technical Report 


## 1. Evidence Classification Summary

| # | Finding | Confirmation level |
|---|---------|---------------------|
| 1 | `_dispatch_plugin_function` assigns caller groups without validating the supplied password | **Confirmed — source code** |
| 2 | `user == "root"` authorization bypass shortcut | **Confirmed — source code** |
| 3 | Whether finding 1/2 are reachable without *any* valid system credential, or only let a valid account impersonate another | **Unresolved — missing source (call site)** |
| 4 | Root-level impersonation test (`-u root -p x`) | **Proposed, not executed — no result available** |
| 5 | `WifiEduGva.disconnect()` OS command injection via `name` parameter | **Confirmed — source code** / execution attempted, inconclusive (client-side ticket error on first attempt, retry result never returned) |
| 6 | `LliurexVersion` subprocess injection via `options` parameter | **Confirmed — source code (grep only, full function body not retrieved)** / untested |
| 7 | `MountManager.restricted_mount` bind-mount escape | **Ruled out** — `mm_check_user` decorator confirmed to restrict target to caller's own home directory |
| 8 | `FileUtils.listDir` command injection | **Ruled out as currently exploitable** — module is missing `import os`/`import subprocess`, calls raise `NameError` |

## 2. Finding 1 — Missing Credential Validation in Plugin Dispatch

**File:** `/usr/lib/python3/dist-packages/n4d/server/core.py`
**Function:** `_dispatch_plugin_function`
**Lines:** 981–1025 (confirmed identically via two independent `nl -ba` captures)

```text
 981  def _dispatch_plugin_function(self,n4d_call_data):
 984      if n4d_call_data["method"] in self.plugin_manager.plugins[n4d_call_data["class"]]["methods"]:
 986          groups=[]
 987          if n4d_call_data["password"]!=None:
 988              groups=self.get_user_groups(n4d_call_data["user"])
 989          else:
 990              groups=["anonymous"]
 992          ok=False
 994          if "allowed_groups" in self.plugin_manager.plugins[n4d_call_data["class"]]["methods"][n4d_call_data["method"]]:
 995              for group in groups:
 996                  if group in self.plugin_manager.plugins[n4d_call_data["class"]]["methods"][n4d_call_data["method"]]["allowed_groups"]:
 997                      ok=True
 998                      break
1002          if not ok:
1003              if "allowed_users" in ...:
1004                  if n4d_call_data["user"] in ...["allowed_users"]:
1005                      ok=True
1007          if n4d_call_data["user"]=="root" and not ok:
1008              ok=True
1010          if ok:
               ... (protected_user / protected_ip substitution, then invokes the plugin method)
```

**What the code does:** Line 987 checks only whether a password value was
*supplied* (`!= None`). If so, line 988 calls `get_user_groups()` using the
**caller-supplied username string**, which looks up that user's real group
memberships from the OS (`pwd.getpwnam` + `os.getgrouplist`). **At no point
in this function is the supplied password compared against that user's
actual password.**

**What the code should do instead:** Before trusting `n4d_call_data["user"]`
for group lookup, the password must be verified to actually belong to that
user (e.g. via `pam_auth`/`validate_user`, the same functions used
elsewhere in this file for the direct `validate_auth` entry point).

**Missing/incorrect security check:** Identity validation. This is not an
authorization-check omission in the access-control-list sense (the
`allowed_groups` check itself is present and looks correct) — it is an
**upstream identity validation failure**: the code trusts a claimed identity
based on the mere shape of the input (`password != None`) rather than a
verified credential.

**Supporting evidence — `get_user_groups`:**

```text
526  def get_user_groups(self,user):
528      gid = pwd.getpwnam(user).pw_gid
529      groups_gids = os.getgrouplist(user, gid)
530      groups = [ grp.getgrgid(x).gr_name for x in groups_gids ]
531      groups.append("*")
532      groups.append("anonymous")
534      groups.append(grp.getgrgid(gid).gr_name)
535      return groups
```

This function takes a username and returns real system groups — it performs
no authentication itself; it is a pure lookup. It is only safe to call with
a username whose identity has already been independently verified.

**For contrast — the function that *does* validate a password**
(`validate_auth`, lines 921–949), used elsewhere in the same file:

```text
936      if type(auth)==tuple or type(auth)==list:
937          auth_type="Invalid user and/or password"
938          user,password=auth
939          ret=self.validate_user(user,password)
940          if ret["status"]==0:
941              validated=True
```

`validate_user` (not retrieved in full, but referenced) is what ultimately
calls PAM. **`_dispatch_plugin_function` never calls `validate_auth` or
`validate_user`.** This asymmetry — one code path validates, the sibling
path does not — is the core implementation mistake.

**Status:** Confirmed by source code. Not yet confirmed by execution.

## 3. Finding 2 — Hardcoded Identity Bypass

**Same function, lines 1007–1008:**

```text
1007     if n4d_call_data["user"]=="root" and not ok:
1008         ok=True
```

If the username string literally equals `"root"`, the call is authorized
regardless of `allowed_groups` or any prior check. Combined with Finding 1,
if `n4d_call_data["user"]` is attacker-controlled input, this is a hardcoded
authorization bypass for any attacker who can set `user` to `"root"`.

**Status:** Confirmed by source code. Reachability depends on Open Question
#1 below.

## 4. Open Question #1 (Blocking — must resolve before writing to the maintainer)

We have not retrieved the function that *calls* `_dispatch_plugin_function`
and therefore do not know what, if anything, gates access to it. Two
materially different scenarios are both consistent with the evidence so far:

- **Scenario A (unauthenticated):** Any network caller can set `user` and
  `password` to arbitrary values with zero prior validation, reaching
  `_dispatch_plugin_function` directly. Severity: critical, unauthenticated
  RCE/privilege escalation.
- **Scenario B (post-auth impersonation):** A caller must first present
  *some* valid local account's credentials (verified elsewhere) to open a
  session, and only *within* that session can they set an arbitrary
  `user` value for a specific call, impersonating a different identity.
  Severity: still critical (horizontal/vertical privilege escalation), but
  requires an initial valid account.

**Required read-only diagnostic commands (safe, inspection-only):**

```bash
grep -n "_dispatch_plugin_function\|_dispatch_core_function\|def execute\|def dispatch\|self.authenticate(" \
  /usr/lib/python3/dist-packages/n4d/server/core.py
```

```bash
nl -ba /usr/lib/python3/dist-packages/n4d/server/core.py | sed -n '600,780p'
```

(Pick the range covering whatever line number the first command reports for
the top-level request/dispatch entry point — adjust `sed` range
accordingly.)

```bash
grep -n "def httpmanager\|def do_POST\|n4d_call_data\[.auth.\]\|n4d_call_data\[.password.\]=" \
  /usr/lib/python3/dist-packages/n4d/server/httpmanager.py
```

This third command checks whether `n4d_call_data["password"]` is populated
*before or after* any authentication step in the HTTP request handler.

## 5. Finding 5 — `WifiEduGva.disconnect()` Command Injection

**File:** `/usr/share/n4d/python-plugins/WifiEduGva.py`
**Function:** `disconnect(self, name, user)`
**Exact line numbers: not available** — this excerpt was retrieved via
`sed -n '1,260p'` without the `nl -ba` line-numbering flag. A follow-up
`nl -ba` capture is needed before this can go in a vendor report with
precise references.

```python
def disconnect(self,name,user):
    with self.semaphore:
        client = NM.Client.new(None)
        self.flush(client)
        found = False
        for connection in client.get_active_connections():
            if (connection.get_id() == name):
                conn = connection.get_connection()
                settings = conn.get_setting_802_1x()
                if (settings and settings.get_identity() == user):
                    found = True
                    client.deactivate_connection_async(connection,None,self.nm_cb,None)
                    self.wait_sync(client)
                    os.system("nmcli connection delete {0}".format(name))
```

**Bug class:** Classic OS command injection — unsanitized string
interpolation into `os.system`. `name` is attacker-controlled (it's a
parameter of a method exposed with `allowed_groups: ['anonymous']` per
`/etc/n4d/conf.d/WifiEduGva.json`).

**Precondition:** A connection matching `name` with 802.1x identity `user`
must exist first — achievable via the sibling `create_connection` method
(also `anonymous`), which this project's own testing used to stage one.

**Execution status:** Two attempts were made in the research session:

1. With the `-t` (ticket) flag — failed client-side with `Failed to load
   user key` before reaching the server (not a server-side defense; a local
   client/ticket-file issue, since `/run/n4d/tickets/<user>` had already
   been observed to not persist).
2. Retry without `-t` was proposed; **its output was never provided to
   the assistant**, so success/failure is unconfirmed.

## 6. Finding 6 — `LliurexVersion` Possible Subprocess Injection (Untested)

**File:** `/usr/share/n4d/python-plugins/LliurexVersion.py`
**Lines (confirmed via `grep -n`):**

```text
16:  p=subprocess.Popen("lliurex-version " + options,shell=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
38:  p=subprocess.Popen(["lliurex-version"],stdout=subprocess.PIPE)
```

Line 16 concatenates a variable `options` directly into a `shell=True`
subprocess call — a textbook injection pattern, **if** `options` is
attacker-controlled via the exposed RPC method (`lliurex_version`,
`allowed_groups: ['anonymous']`). We only have the two grep hits, not the
enclosing function signature, so we cannot confirm the parameter is
externally reachable without retrieving the full function body.

**Required follow-up (read-only):**

```bash
nl -ba /usr/share/n4d/python-plugins/LliurexVersion.py | sed -n '1,45p'
```

**Status:** Hypothesis only. No test was executed against this path.

## 7. Root Cause Analysis (Finding 1, the principal issue)

1. **Expected behavior:** A privileged plugin method should only execute
   for a caller whose claimed identity has been cryptographically or
   credential-verified (e.g. against PAM, or a server-issued ticket proven
   to belong to that identity).
2. **Actual behavior (per source):** The dispatch layer substitutes "a
   password field is non-null" for "the password is valid for this user."
3. **Security control that failed:** Identity/credential verification at
   the authorization decision point.
4. **Trust boundary affected:** Network client (any host reaching TCP/9779)
   → `n4d-server` process running as `root` (confirmed via
   `systemctl show n4d.service -p User` → `User=root`).
5. **Underlying implementation mistake:** Conflating "input shape is
   present" with "input is authenticated" — a presence check used in place
   of a validity check.
6. **Potential consequences:** If Scenario A (Section 4) is confirmed,
   unauthenticated remote callers could invoke any plugin method whose
   `allowed_groups` includes a group obtainable by an arbitrary existing
   system username (including, per Finding 2, literally `"root"`),
   resulting in remote code execution as root via any plugin method that
   wraps `os.system`/`subprocess` with `shell=True` on attacker-influenced
   input (several such methods exist across plugins per the earlier
   `grep -RInE 'os\.system|subprocess'` sweep).
7. **Defensive remediation (proposed patch, conceptual — not tested
   against the real codebase):**

```diff
  if n4d_call_data["method"] in self.plugin_manager.plugins[n4d_call_data["class"]]["methods"]:
      groups=[]
-     if n4d_call_data["password"]!=None:
-         groups=self.get_user_groups(n4d_call_data["user"])
-     else:
-         groups=["anonymous"]
+     if n4d_call_data["password"]!=None:
+         auth_result = self.validate_user(
+             n4d_call_data["user"], n4d_call_data["password"]
+         )
+         if auth_result["status"] != 0:
+             return n4d.responses.build_authentication_failed_response()
+         groups = auth_result["return"][1]
+     else:
+         groups=["anonymous"]
```

And separately, for Finding 2:

```diff
-     if n4d_call_data["user"]=="root" and not ok:
-         ok=True
+     # Removed: hardcoded identity bypass. "root" must satisfy the same
+     # allowed_groups / allowed_users check as any other identity.
```

## 8. Impact Assessment

| Factor | Assessment | Basis |
|--------|------------|-------|
| Likelihood | Unresolved (depends on Open Question #1) | Source review only |
| Impact if Scenario A | Critical — unauthenticated RCE as root | Service confirmed running as root; multiple plugins contain `os.system`/`subprocess` with `shell=True` |
| Impact if Scenario B | High — authenticated privilege escalation / impersonation | Same |
| Affected scope | Confirmed: this package version (`n4d 0.1968.5`) in this lab image. Unknown: whether other N4D versions share this code. Not assessed. | — |

## 9. Open Questions and Limitations

1. **Blocking:** Who calls `_dispatch_plugin_function`, and does that caller
   perform any authentication *before* reaching it? (Section 4.)
2. Does `key_auth` (referenced, body not retrieved) impose any real
   validation, or can any non-empty string succeed as in `validate_auth`
   line 932 (`groups=["*","root"]` on any "validated" key)?
3. Line numbers for `WifiEduGva.py` and the full body of
   `LliurexVersion.lliurex_version` are not yet captured with `nl -ba`.
4. No test of Finding 1/2 has produced a confirmed result. The proposed
   `-u root -p x` test should be run and its exact output recorded before
   any report reaches the maintainer.
5. This report should not be sent to the maintainer until Open Question #1
   is resolved — sending an unconfirmed "unauthenticated RCE" claim that
   turns out to be "requires a valid low-privilege account" would damage
   the report's credibility and should be avoided.
