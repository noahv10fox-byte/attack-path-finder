# Mapping real exports into a feed

The tool needs four lists. Your exports already contain everything; the work is
choosing a stable id per object and being honest about which fields are evidence
versus guesses.

Build **id-first**: every `src`/`dst` must exist in `accounts`, `hosts`, `groups`
or `shares`, otherwise the edge is dropped (and `apf validate` tells you).

## Field-by-field map

| Export | What to pull | Feed field |
| --- | --- | --- |
| AD users<br>`Get-ADUser -Filter * -Properties ServicePrincipalNames,TrustedForDelegation,Enabled` | sAMAccountName, display name, SPN presence, delegation flags | `accounts[]`: `id` = lowercased sAMAccountName, `name`, `type` (`service_account` when SPNs exist), `can_delegate` |
| AD group membership<br>`Get-ADGroupMember -Recursive` | group name + member sAMAccountNames | `groups[]`: `id`, `name`, `members`, plus `is_high_privilege` from **your own** tier-0 list |
| AD objects with `adminCount` / `msDS-KeyVersionNumber` | accounts flagged privileged by AD itself | `accounts[].is_admin` |
| MFA inventory (Entra ID sign-in, Duo, Okta) | confirmed enforcement per account | `accounts[].mfa` — only `true` when enforcement is confirmed; leave the key out when unknown |
| CMDB / asset inventory | hostname, OS, owner, subnet | `hosts[]`: `id` = lowercased hostname, `name`, `os` |
| Port scan (Nessus, Qualys, nmap `-p 3389,445,5985`) | open service per host | `hosts[].exposed_rdp` / `exposed_smb` / `exposed_winrm` |
| Local admin inventory<br>`Get-LocalGroupMember -Group Administrators` fleet-wide, or LAPS inventory | host → local admin principals | `hosts[].local_admin_accounts` (only principals that exist in `accounts` create edges) |
| Authorized secrets scan (`unattend.xml`, GPP `cpassword`, config files) | host has credential-like material | `hosts[].stored_creds_files` |
| Hardening report (`gpresult`, GPO backup analysis, CIS benchmark) | host has policy gaps you classified | `hosts[].gpo_weaknesses` |
| Reachability evidence: firewall rules actually permitting 445/3389, VPN/subnet membership, successful-auth scan output, SMB/RDP session inventory | account → host pairs observed or permitted | `hosts[].reachable_accounts`, `hosts[].reachable_via` |
| Share ACLs (`Get-SmbShareAccess`, `Get-Acl` over UNC, share-permission report) | path, host, allowed principals, read vs change | `shares[]`: `id`, `path`, `host`, `allowed_accounts` / `allowed_groups`, `permissions`, `sensitive` |

## Order of work

1. **CMDB + AD** — defines the id universe.
2. **Scan exposure** — adds `exposed_*`.
3. **Local admin inventory** — the highest-signal field in the model after
   reachability.
4. **Reachability** — the one field that can invent or hide an entire attack path.
   Start with a conservative subset you can defend in a review.
5. **Share ACLs** — expand groups into `allowed_groups` where your export gives
   you group names; the graph resolves membership itself.
6. **Data classification** — `sensitive: true` on the few shares that matter.

## Id scheme

Pick one and never change it:

```
account : lowercased sAMAccountName        u-maria
host    : lowercased hostname              h-file01
group   : lowercased sAMAccountName        g-finance
share   : lowercased UNC, slashes → dashes s-file01-finance
```

Renaming an id between snapshots looks like "object deleted + object created" in
`apf diff`, so a scheme change destroys the trend line. Prefixes make reports
readable and prevent a group and a host from colliding.

## PowerShell starting points

```powershell
# Accounts
Get-ADUser -Filter * -Properties ServicePrincipalNames, TrustedForDelegation, AdminCount |
  Select-Object @{n='id';e={$_.SamAccountName.ToLower()}},
                @{n='name';e={$_.Name}},
                @{n='is_admin';e={$_.AdminCount -eq 1}},
                @{n='can_delegate';e={[bool]$_.TrustedForDelegation -and $_.TrustedForDelegation -ne 'NotDelegated'}} |
  ConvertTo-Json

# Recursive group membership (flatten in the transform, or keep only direct
# members and let the graph walk nesting)
Get-ADGroup -Filter * | ForEach-Object {
  $g = $_
  [pscustomobject]@{
    id      = $g.SamAccountName.ToLower()
    name    = $g.Name
    members = @(Get-ADGroupMember -Identity $g -Recursive |
                Where-Object { $_.objectClass -eq 'user' } |
                Select-Object -ExpandProperty SamAccountName |
                ForEach-Object { $_.ToLower() })
  }
} | ConvertTo-Json -Depth 4

# Share permissions
Get-SmbShare | ForEach-Object {
  $share = $_
  Get-SmbShareAccess -Name $share.Name | ForEach-Object {
    [pscustomobject]@{ share = $share.Name; path = $share.Path; principal = $_.AccountName; permission = $_.AccessRight }
  }
} | ConvertTo-Json
```

## Transform pattern

Keep the transform next to the feed so a number in a report can always be traced
back to the export that produced it:

```
exports/           ad-users.json, ad-groups.json, cmdb.csv, scan.json, acls.json
transform.py       exports -> posture.json (stable ids, validation via apf)
posture.json       generated, git-ignored
reports/           apf output, git-ignored
```

```python
# transform.py (sketch)
import json

users = json.load(open("exports/ad-users.json"))
feed = {
    "metadata": {"sources": ["ad-users.json", "cmdb.csv", "scan.json"]},
    "accounts": [
        {
            "id": u["id"],
            "name": u.get("name"),
            "type": "service_account" if u.get("spn") else "domain_user",
            "mfa": u.get("mfa_verified"),          # omit when unknown
            "can_delegate": bool(u.get("can_delegate")),
            "is_admin": bool(u.get("is_admin")),
        }
        for u in users
    ],
    # hosts, groups, shares ...
}
json.dump(feed, open("posture.json", "w"), indent=2)
```

Then:

```bash
apf validate posture.json --strict
apf run posture.json -o reports/today.md
```

## Pitfalls that produce wrong answers

* **Blanket `reachable_accounts`.** "All users can reach the file server" hides
  which accounts actually matter and inflates every blast radius.
* **Flattening groups by hand.** One missed member is one missed path; put
  membership in `members` and let the graph expand it.
* **`mfa: true` because the tenant supports MFA.** Only set it when enforcement
  is confirmed for that account.
* **Mixed id casing.** Resolved case-insensitively, but two ids that differ only
  by case are rejected — pick a canonical form in the transform.
* **Treating a stale export as current.** Put `collected_at` in `metadata` and
  compare it against the review date.
