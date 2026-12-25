# The Keychain mirror (macOS)

Some macOS apps read their secrets only from the login Keychain. The Keychain mirror copies the vault items you choose
into the login Keychain, and `dybw-agent` keeps those copies up to date. The copy is one way: the vault is the
source, and an edit made in the Keychain never goes back to the vault.

The mirror is off until you turn it on, per profile, on each Mac. It does nothing on Linux, where apps read the vault
through bwss. The design record is ADR 0026 in the dybw specification repository.

## The trade-off

Everywhere else, dybw keeps a value inside the agent. There, every read goes through the caller policy and the audit
log, and nothing can be read while the profile is locked. A Keychain copy has none of that protection:

- it stays readable after `dybw lock`, the idle lock and `dybw agent stop`, for as long as your login keychain is
  unlocked (normally, while you are logged in);
- the apps named on the item read it without a prompt, and dybw's audit log never sees those reads;
- the list of those apps comes from the synced vault, so anyone who can edit the item can choose which app reads it
  silently. For an organization item, that includes the organization's admins.

Any other program gets macOS's own password prompt: a terminal running `security find-generic-password -w`, or an
AI agent. Mirror only what an app cannot get any other way. The device switch below keeps the decision on this Mac:
a marker synced from another device, or added by an organization admin, copies nothing until you enable the mirror
here.

## Commands

| Command | What it does |
|---------|--------------|
| `dybw keychain enable` | Turn the mirror on for the profile on this Mac |
| `dybw keychain disable` | Turn it off, and delete every copy the profile made |
| `dybw keychain list` | The copies, then on stderr the switch, the apps left out and the items skipped |

Each one takes `-p, --profile <name>`. Only you can run `enable` and `disable`. An AI-class caller, a caller the
agent cannot identify, or a detached one, is refused and audited, and gets `dybw: denied (see the agent log)` with
exit code 1. A caller is detached when its parent exited, or it was started by launchd or a subreaper (see
[policy.md](policy.md)): nothing is left to tell who it works for, and it could be an AI agent's leftover. A
LaunchAgent job is refused too. Run `enable` and `disable` from your own shell. On Linux, all three commands fail
with "the Keychain mirror is macOS only (Linux apps read the vault through bwss)".

### `enable`

```sh
dybw keychain enable
```

`enable` does not unlock the profile. When the profile is already unlocked, the mirror runs right away. Otherwise
it runs at the next unlock. After that, it runs after every unlock and every sync of the profile, in the background,
so neither an unlock nor a sync waits for a Keychain prompt.

The switch is the file `~/.local/state/dybw/profiles/<profile>/keychain`. It counts as on only while it is a regular
file that you own, with no group or other permissions (mode 0600). A link, a directory, another owner or a wider mode
counts as off, and `dybw doctor` reports it as a problem.

### `disable`

```sh
dybw keychain disable
```

`disable` removes the switch, then deletes every copy the profile made: the copies its report lists, and any other
copy found in the Keychain under the profile's label. A lock does not cancel it.

- A copy the Keychain refuses to delete stays in the report (audited `keychain-remove` Failed), and `disable` still
  exits with code 0. `dybw doctor` then shows `off, but N copies were not removed`. Run `disable` again to retry.
- When the switch file cannot be removed, the Keychain cannot be listed, or the report cannot be written, `disable`
  exits with code 1 (`dybw: internal agent error`; the agent log says which). The copies are still deleted where the
  Keychain allows it, and the switch is off unless its own file was the problem. Run it again to retry.

A successful new `dybw login`, and a purge (`rbw purge`), do the same as `disable`: every copy goes and the switch is
turned off. A new account session must be enabled again.

### `list`

```sh
dybw keychain list
```

`list` reads what the last run recorded. It does not read the Keychain, and it does not need the profile to be
unlocked. Keychain Access shows what is in the Keychain right now.

stdout has one line per copy, with four tab-separated columns:

| Column | Content |
|--------|---------|
| service | `keychain:id` |
| account | `keychain:account`, or the login username; `-` when empty |
| apps | the apps that read it without a prompt, comma-separated; `-` when none |
| item id | the vault item's id |

stderr adds these lines, prefixed with `dybw: `:

| Line | Meaning |
|------|---------|
| `the Keychain mirror is off on this device (dybw keychain enable)` | The switch is off (or not trusted) |
| `<service>: app left out: <path> (<why>)` | A `keychain:app` path that is not absolute, does not exist or is not an `.app` bundle |
| `<service>: app the Keychain would not trust: <path>` | macOS refused that app; the copy was made without it |
| `skipped <service> (item <id>): <reason>` | A marked item that was not copied, or whose copy was kept as it was; `-` stands for a missing part |

Every cell is escaped like `dybw list` output, so a control character in a field cannot reach your terminal. `list`
exits with code 0.

An AI-class caller, or a caller the agent cannot identify, sees only the switch, plus the item id and service of each
copy and skip. It gets no account, app path or skip reason. Its listing is audited (`keychain-list`).

## Marking an item

Add custom fields to the item, in any Bitwarden client:

| Field | Kind | Meaning |
|-------|------|---------|
| `keychain:id` | text | Required. The Keychain service of the copy, trimmed. Any text that is not blank and holds no NUL |
| `keychain:account` | text | The Keychain account. Defaults to the login's username, or empty |
| `keychain:app` | text | The apps that read the copy without a prompt, one absolute path per line |
| `keychain:password` | hidden | The value to copy. Without it, the login's password is copied |
| `keychain:encoding` | text | `base64`: the `keychain:password` field holds base64 of bytes, and the bytes are copied |

For example, for an app that reads the service `com.example.sync`:

```text
keychain:id       com.example.sync
keychain:account  me@example.com
keychain:app      /Applications/Example.app
```

Then sync, or wait for the next sync:

```sh
dybw sync
dybw keychain list
```

Rules for the fields:

- **App paths.** Each path must be absolute, and must resolve to an existing `*.app` directory that holds
  `Contents/Info.plist`. Symlinks are resolved first. A path that fails is left out, and the copy is made without it.
  Without any app, every reader gets the Keychain's prompt. `dybw-agent` itself is always on the access list, so it
  can update the copy.
- **One account per service.** The service is the item's id in the `keychain` namespace. When two marked items have the
  same `keychain:id`, only one is copied, and the other is skipped as `duplicate of <item id>`. A personal item wins
  over an organization item, then the older item wins.
- **A Keychain item dybw did not make is never touched.** Each copy is labelled `dybw:<profile>/<item id>` and
  carries the generic attribute `dybw`. If another Keychain item already has the same service and account, the
  vault item is skipped and the other item is left alone. Two profiles never touch each other's copies.
- **Only the item dybw wrote is updated in place.** Any program that can write your login keychain can make an item
  with a copy's label, generic attribute and comment, and let every app read it. So dybw keeps the Keychain's
  persistent reference of each copy it writes, in the report, and updates a copy in place only when the item it finds
  has that reference. Any other item with the copy's label is deleted, and the copy is added again with dybw's own
  access list (`keychain-replace`).
- **Encoding.** `keychain:encoding=base64` works only together with a `keychain:password` field. On the login's own
  password, the item is skipped (`encoding-on-user-source`).

### Which changes rewrite a copy

The mirror remembers each copy's service, account, apps and a keyed fingerprint of its value, never the value itself.
It writes a copy again only when one of those changes in the vault:

- a new value, service or account updates the copy in place, when it is the item dybw last wrote (see above);
  otherwise the copy is replaced. A copy made before dybw kept persistent references is replaced the first time it
  is written again;
- a new set of apps replaces the copy: it is deleted, then added again, because macOS cannot edit an access list.
  If that add fails, the item has no copy until the next run adds it (audited as `keychain-lost`).

So a value you edit by hand in Keychain Access stays until the vault item changes. A copy you delete by hand, or whose
service or account you edit, is written again at the next run.

A copy is deleted when you remove `keychain:id`, trash or delete the item, or when the item becomes one that is never
mirrored. A copy whose item cannot be read right now, or that needs a newer dybw, is kept as it is.

## What is never mirrored

Whatever the fields say, these items are skipped. `dybw keychain list` and `dybw doctor` show each one with its
reason:

| Reason | Item |
|--------|------|
| `wrong-type` | Any type other than a login or a secure note, so SSH keys, cards and identities |
| `reprompt` | An item that asks for the master password again |
| `note-value` | A value taken from the notes: `keychain:location=notes`, or a secure note without a `keychain:password` field |
| `totp-seed` | A value that starts with `otpauth://` or `steam://` (any case), or equals the item's own TOTP key |
| `view-password-hidden` | An organization item whose password you may not see |
| `invalid-id` | A `keychain:id` holding a NUL (a blank one counts as no marker) |
| `reserved-id` | A `keychain:id` the namespace reserves. The `keychain` namespace reserves none today |
| `duplicate of <item id>` | Another item has the same `keychain:id` |
| `encoding-on-user-source`, `unknown-encoding`, `invalid-base64`, `unknown-location` | A `keychain:encoding` or `keychain:location` the item cannot have |

Two more reasons keep an existing copy as it is, rather than skipping the item:

| Reason | Item |
|--------|------|
| `newer-format` | The item needs a newer dybw (`dybw:requires`) |
| `cannot be read (<why>); its copy is kept` | The item cannot be read right now, for example an organization item whose key this account does not hold |

`newer-format` is listed whether or not the item has a copy. An item that cannot be read is listed only when it has a
copy; without one, it is not listed at all.

Items in the trash are never read, so they are not listed; a trashed item's copy is deleted. The TOTP check compares
the value with the item's own TOTP key after taking the `secret=` out of an `otpauth://` URI, dropping spaces and `=`
padding, and ignoring case. A raw TOTP seed that is not the item's own key cannot be told apart from a password, and
is copied.

Organization items are mirrored like personal ones. Their `keychain:app` takes effect with no per-item
confirmation; the device switch is the only consent. That is a deliberate exception to the data model's rule for
organization items.

## Audit

Every change to a copy is one line in the audit log, `~/.local/state/dybw/audit.log`. `dybw audit` shows its op,
item id and verdict. The log file also holds a `keychain` object with the service, account, apps, the apps left out
and the reason, which `dybw audit` does not show. The value is never logged. Reads by apps are the Keychain's own and
are not logged.

| Op | Verdict | When |
|----|---------|------|
| `keychain-add` | Confirmed | A new copy |
| `keychain-update` | Confirmed | A copy changed in place |
| `keychain-replace` | Confirmed | A copy deleted and added again for a new app set |
| `keychain-remove` | Confirmed, Failed | A copy deleted, with why (`unmarked`, `trashed`, `deleted`, a skip reason, `the mirror was turned off`, `a new login`, `the profile was purged`); Failed when the Keychain refused |
| `keychain-lost` | Failed | The old copy was deleted to change its apps, and the new one could not be added |
| `keychain-skip` | Denied | A marked item not copied; logged once, when the skip is new. Without an item id: the Keychain could not be listed. A mirror run logs that once (every run while the report cannot be read either), but a removal (`disable`, a new login, a purge) logs it on every call |
| `keychain-enable` | Confirmed, Denied, Failed | `dybw keychain enable` |
| `keychain-disable` | Confirmed, Denied, Failed | `dybw keychain disable` |
| `keychain-clear` | Failed | The removal at a new login or purge did not finish |
| `keychain-list` | Listed, Failed | `dybw keychain list` by an AI-class or unidentified caller |

Lines written by a mirror run name the agent itself as the caller. Lines written by a removal name the program that
asked for it.

## `dybw doctor`

On macOS, `dybw doctor` reads the switch and the mirror's report. It never reads the Keychain.

| Line | Meaning |
|------|---------|
| `[ok] keychain mirror: on, N copies` | The switch is on |
| ``[ok] keychain mirror: off; `dybw keychain enable` copies the items marked keychain:id`` | Off, and no copy is left |
| ``[warning] keychain mirror: off, but N copies were not removed; `dybw keychain disable` tries again`` | Off, with copies the Keychain would not delete |
| `[problem] keychain switch: <path>: <why>; the switch counts as off until it is fixed` | The switch file is not trusted |
| `[problem] keychain mirror: <path>: <error>` | The report cannot be read |
| `[warning] keychain skipped: <service> (item <id>): <reason>` | One line per skipped item; `the Keychain: …` when the Keychain could not be listed |

When `dybw doctor` runs as an AI-class caller, or as a caller it cannot identify, the skip lines leave out the
reason, as `dybw keychain list` does.

## Files

Both files live in the profile's state directory, `~/.local/state/dybw/profiles/<profile>/`, are device state, and
must never be synced:

| File | Content |
|------|---------|
| `keychain` | The switch: on while it exists as a 0600 regular file you own |
| `keychain-report.json` | What the last run did: each copy's service, account, apps, apps left out, value fingerprint and the Keychain's persistent reference of it, and the skipped items with why. Never a value |

## Troubleshooting

- **`list` says the mirror is off after `enable`.** Run `dybw doctor`. A `[problem] keychain switch` line means the
  file has the wrong owner or mode: `chmod 600` it, or run `dybw keychain disable` and then `enable`.
- **An item is missing from `list`.** Look for its `skipped` line on stderr. No line at all means the item is not
  marked in this profile, is in the trash, or the profile has not synced since you marked it (`dybw sync`).
- **The app still prompts.** Check the `app left out` and `app the Keychain would not trust` lines. The path must be
  the `.app` bundle itself, for example `/Applications/Example.app`, not the binary inside it. In Keychain Access,
  open the copy and look at its Access Control tab.
- **`another Keychain item has this service and account`.** An item you or another app made holds that service and
  account. dybw never overwrites it: delete it by hand, or choose another `keychain:id` or `keychain:account`.
- **`skipped - (item -): the Keychain cannot be read: …`.** The login keychain was locked and could not ask to be
  unlocked, or Keychain access was refused. The next run tries again.
- **A Keychain prompt about `dybw-agent` after an upgrade.** The access list names the agent binary that made the
  copy. A rebuilt or newly installed agent may not count as the same program, so an update can prompt or be refused.
  This is not yet confirmed on a real Keychain. Allow it in the prompt, or run `dybw keychain disable` and then
  `enable` to write fresh copies.
- **`doctor` says `off, but N copies were not removed`.** The Keychain refused to delete some copies at the last
  `disable`, login or purge. Run `dybw keychain disable` again, or delete them by hand in Keychain Access (their
  label starts with `dybw:<profile>/`).
- **Two Macs, one vault.** Each Mac mirrors only after its own `enable`. Marking an item on one Mac copies nothing on a
  Mac where the mirror is off.

## Owner checklist

The tests never touch the real Keychain. They use a fake. Run these steps by hand on a Mac before relying on the
mirror, and check each step both in Keychain Access and with `dybw keychain list`.

1. Run the port probe. It uses the throwaway service `dybw-kc-probe` and deletes its copy at the end. Every step
   should print PASS, and the exit code should be 0:

   ```sh
   cargo run -p dybw-peer --example kc_probe
   cargo run -p dybw-peer --example kc_probe -- --app "/Applications/Some App.app" --pause
   ```

   With `--pause`, inspect `dybw-kc-probe-2` in Keychain Access. `security find-generic-password -s dybw-kc-probe-2`,
   without `-w`, should show it without printing the value.

   Steps (c2) and (c3) check the persistent-reference rule. (c2) writes without the reference of the last write, as
   for a planted item: the copy must be replaced, and the new item must get another persistent reference. If (c2)
   fails because the reference stayed the same, an item deleted and planted again at the same service and account
   would pass for the copy, and the rule does not protect it.
2. Enable the mirror on one profile: `dybw keychain enable`.
3. Mark a test login with `keychain:id` and `keychain:app`, then `dybw sync`. The copy appears, with the app on its
   access list.
4. Read it from that app: no prompt.
5. Read it with `security find-generic-password -s <service> -w`: macOS prompts.
6. Change the value in the vault and sync: the copy holds the new value (`keychain-update` in `dybw audit`).
7. Remove `keychain:id` from the item and sync: the copy is gone (`keychain-remove`, `unmarked`).
8. Mark it again, sync, then `dybw keychain disable`: the copy is gone, and `list` says the mirror is off.
