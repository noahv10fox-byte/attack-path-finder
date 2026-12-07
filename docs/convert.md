# Converting third-party exports

`apf` is feed-driven by design: it never touches the network and never guesses
relationships an export does not assert. The bridge to a real environment is a
converter that maps an export's vocabulary onto the five edge types this tool
understands, and reports honestly what it could not map.

## CSV

```bash
apf convert csv inventory.csv -o posture.json
apf validate posture.json --strict
```

The CSV must have a header row. A `kind` column (`account`, `host`, `group`,
`share` — aliases accepted) selects the section; common column names are
recognised automatically (see `COLUMN_ALIASES` in `convert_csv.py`). A single
file can mix kinds, so a CMDB export with one row per asset works directly.
Lists (members, allowed accounts, reachable accounts, reachable_via) can be
comma- or semicolon-separated in one cell.

## BloodHound

```bash
apf convert bloodhound sharphound.json -o posture.json --report conversion.json
apf validate posture.json --strict
apf run posture.json
```

### What is mapped

| BloodHound edge | Feed edge(s) produced |
| --- | --- |
| `MemberOf` | `member_of` (account → group), group membership list |
| `AdminTo` / `LocalAdmin` | `local_admin_on` (account → host), `local_admin_accounts` |
| `CanRDP` | `can_reach_host` via rdp |
| `CanSMB` / `ExecuteDCOM` | `can_reach_host` via smb |

### What is reported, not modelled

BloodHound carries ACL edges (`GenericAll`, `GenericWrite`, `WriteDacl`,
`WriteOwner`, `ForceChangePassword`) that this tool's edge set does not
represent: they are not reachability in the lateral-movement sense, they are
permission to modify an object. `apf convert` lists every one of them in the
conversion report's `dropped` array with the source, target and edge kind, so
they can be reviewed separately instead of being silently dropped or,
worse, turned into fake reachability.

### Node kind detection

Node kind is inferred from BloodHound's `Kinds`/`Properties.name` fields:
names containing "computer" or "host" become hosts, "group" becomes a group,
everything else becomes an account. Hosts are marked `exposed_smb: true` by
default because BloodHound's reachability edges already encode the protocol;
`reachable_via` is populated from the edges that were seen.

### Limits

* Shares are not produced by this converter: BloodHound does not model share
  ACLs. Add them by hand or from a separate share-ACL export.
* Tier assignment is left at the defaults (accounts tier 2, hosts tier 1).
  Override in the feed or via a scoring profile.
* MFA, delegation and credential-reuse flags are not present in BloodHound
  exports; set them from your identity export.

### Adding a new source

Converters live in `attack_path_finder.convert`. A converter is a function
`from_<source>(payload) -> (Feed, ConversionReport)`. Register it in
`SUPPORTED_SOURCES` and add a branch in `convert()`. The CLI picks it up
automatically via `apf convert <source>`.
