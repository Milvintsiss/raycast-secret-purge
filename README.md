# raycast-secret-purge

Removes passwords, API keys and other secrets from the [Raycast](https://www.raycast.com) clipboard history once they are
older than one hour, and keeps everything else for as long as Raycast keeps it.

Raycast lets you exclude apps from the clipboard history and ignores copies that password managers mark as concealed,
but it has no way to expire sensitive entries early. This tool runs every 10 minutes from a LaunchAgent and deletes,
directly in Raycast's encrypted database, the entries that look like secrets.

> Unofficial. Not affiliated with Raycast. Writing to Raycast's database is unsupported: the tool takes an encrypted
> backup before each deletion and checks the database afterwards, but use it at your own risk.

## Requirements

- macOS, Raycast **v1**. Raycast v2 uses another database format and is not supported.
- Xcode Command Line Tools (`xcode-select --install`)
- Homebrew SQLCipher: `brew install sqlcipher`

Tested on an Intel Mac with Raycast 1.104.39, SQLCipher 4.21.0, OpenSSL 4.1.0 and Swift 5.9.2. The build on Apple
Silicon has not been tested yet.

## Install

```sh
./build.sh      # builds and signs ./raycast-secret-purge
./install.sh    # installs it to ~/.local/bin and starts the LaunchAgent
```

`install.sh` runs a read-only `check` first: macOS then asks for access to the Keychain item `Raycast`, answer
**Always Allow**. The access is bound to this binary's code signature, so it is asked again after each rebuild.

Options, as environment variables:

| Variable     | Default | Effect                                                    |
|--------------|---------|-----------------------------------------------------------|
| `MIN_AGE`    | `60`    | Minutes an entry must be old before it is removed         |
| `PERSONAL=1` | off     | Also remove links holding personal data (see below)       |

```sh
MIN_AGE=30 PERSONAL=1 ./install.sh   # reinstall with other options
./install.sh uninstall               # stop and remove the LaunchAgent and the binary
```

Each deletion is logged in `~/Library/Logs/raycast-secret-purge.log`, as counts by kind, never the content.

## Commands

```sh
raycast-secret-purge check            # read-only, on a temporary copy: what would be removed, as counts
raycast-secret-purge list [--shape]   # read-only: matching entries, masked (first 3 chars, or a/A/9 shapes)
raycast-secret-purge audit            # read-only: shapes of short entries NOT matched, to spot missed secrets
raycast-secret-purge purge            # deletes the matching entries (what the LaunchAgent runs)
raycast-secret-purge selftest         # runs the detector on built-in samples
```

Common options: `--min-age MINUTES` (default 60), `--mode strict|normal` (default strict), `--personal`.

## What is removed

An entry is removed only when **both** its first copy and its last copy are older than `--min-age`, it is not pinned,
and it is text or a link (never images or files). It is removed when it is:

- **A known key format**: private keys, Anthropic, OpenAI, GitHub, GitLab, Slack, AWS, Google, Stripe, npm, PyPI,
  Hugging Face, SendGrid, JWT, `Bearer` tokens, `SECRET=` / `TOKEN=` / `PASSWORD=` / `API_KEY=` assignments.
- **A link with a secret**: `user:password@` credentials, or a parameter whose name says it holds a secret (`token`,
  `password`, `pwd`, `code`, `secret`, `key`, `signature`, `session`, `nonce`, `otp`, `pin`...). Parameters are looked for
  in the query, the fragment (`#access_token=`) and the path (`;jsessionid=`), and links nested in other links, even
  percent-encoded several times, are looked into too. Empty values, booleans and placeholders such as `${TOKEN}` do not
  count.
- **Copied from a password manager** (1Password, Bitwarden, KeePassXC, Strongbox, Apple Passwords...), whatever it looks
  like, except links and e-mail addresses.
- **Password-like or key-like**: 8 to 64 characters mixing at least three of lowercase, uppercase, digits and symbols
  with enough entropy, or 20+ characters of random-looking key characters.
- **Strict mode only** (the default): any short single word mixing letters with digits or symbols, such as
  `monchat2019`, `Soleil!` or `hunter2`. Links, e-mail addresses, paths, numbers, versions, UUIDs, plain words, code
  and identifiers without digits are kept. `--mode normal` turns this off.

With `--personal`, links holding personal data are removed too: e-mail addresses in a link (`mailto:`, in the path or a
parameter, even encoded), `tel:` / `sms:` numbers, and parameters such as `email`, `name`, `login`, `phone`, `address`
or `zip`. An e-mail address copied on its own is not a link and is kept.

## Limits

- Content alone cannot tell a free-form password from ordinary text: a passphrase with spaces or a password made of a
  single plain word is not detected, unless it was copied from a listed password manager. The reliable fix is to copy
  passwords from a manager that marks its copies as concealed: Raycast then never records them.
- False positives exist, mostly in strict mode (order numbers, licence keys, IDs). Run `list --shape` and `audit` to
  see what is removed and what is kept, and use `--mode normal` if strict removes too much.
- It does not protect against a program reading the clipboard live, only against secrets lingering in the history.
- Raycast's window may show a removed entry until Raycast reloads its history.

## Security design

- The database key is read from the Keychain in-process and never leaves the process: no child process, no argument,
  no environment variable, no file. Only this binary is granted access to the Keychain item.
- SQLCipher and libcrypto are linked statically, and the binary is signed with the hardened runtime, so other code
  cannot be injected into it (`DYLD_INSERT_LIBRARIES` is ignored).
- Before deleting, the tool writes an encrypted backup next to its own data
  (`~/Library/Application Support/raycast-secret-purge`, mode 600). It deletes in a single transaction, with
  `secure_delete` on, re-checking the age condition, then runs `PRAGMA quick_check`: the backup is removed if the check
  passes, and kept otherwise.
- `check`, `list` and `audit` work on a temporary copy and never write to Raycast's database.

## How the database is opened

Raycast v1 keeps its clipboard history in `~/Library/Application Support/com.raycast.macos/raycast-enc.sqlite`,
encrypted with SQLCipher 4. The passphrase is the hex SHA-256 of the Keychain item `Raycast` / `database_key` followed
by a fixed salt, as found by [raybridge](https://github.com/jlokos/raybridge).

## License

Copyright (C) 2026 [Milvintsiss](https://github.com/Milvintsiss).

Licensed under the [GNU General Public License v3.0 or later](LICENSE). You may use, modify and redistribute this
program, including commercially, provided that any program that includes or modifies it is also distributed as open
source under the GPL, with its source code, and that the copyright and license notices crediting the author are kept.
