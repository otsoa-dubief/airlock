# Changelog

## 0.3.2 — 2026-12-31

- Security fix (GHSA-354j-x4pr-qwpj, reported by @spolrot): `cd ~; echo x > .zshrc` wrote a startup file, and `cd
  ~/.hermes; echo x > airlock.yaml` airlock's own policy. airlock followed a `cd` only when it came first and a `&&`
  came right after. It now follows every `cd`, `pushd` and `popd`, wherever it stands: after a `;`, a newline or `||`,
  after another command, in parentheses, braces, an `if` or a loop, with no folder, with an option, to `$HOME` or a
  variable set on the line, in the string of a `bash -c` or an `eval`, in `$(...)` and in a heredoc read by a shell. A `cd`
  can fail, so what follows a `;` is checked in the folder before as well; what a `&&` ties to it is not. The same
  goes for the agent's memory and skills, and for files written then run.
- A relative name that a program writes in a `bash -c '...'` or a heredoc read by a shell is checked in the working
  directory (`bash -c 'tee .zshrc'` from the home folder was free). Found while fixing the above.
- A command that leads to more than 64 folders is refused, with the advice to split it.
- Checked against a real bash on generated commands, and on real agent commands: none refused that was free before.

## 0.3.1 — 2026-12-30

- Output redirections read as bash reads them. `echo x >& ~/.zshrc`, `x>&file`, `x&>file`, `a1>file` and `1<> file`
  write a file, and airlock did not see it: a startup file or its own policy could be written that way. Found while
  fixing the false match below; now compared with the files a real bash creates.
- False match fixed: `2>&1`, `>&2` and `2>&-` name a descriptor, not a file called `&1`. In a protected folder, any
  command that joined its two streams was refused as a write. Reported in #4.
- False match fixed: the `(.*?)` of a regular expression (`python3 -c "... re.findall(r'href=\"(.*?)\"', page)"`,
  `grep -oE`, `sed -E`, `execute_code`) was read as a wildcard, and in the home folder `.*` matches `~/.ssh`. Only a
  quoted group with no name in it, given to a program that reads regular expressions; never when the text names a
  shell or `glob`. `cat .*`, `bash -c 'cat .*'` and `zsh -c 'cat (.*)'` stay walled. Reported in #4.
- Mail sent with himalaya counts as a message: `message send`, `write`, `reply`, `forward` and `template send`, the
  form Hermes's own himalaya skill recommends. It asks for approval like `mail`, `msmtp` or `mutt`. Reported in #4.
- `hermes airlock log` prints the rule of each decision (`[walls.paths]`), which the journal already held. Asked in #3.
- Patch headers read as Hermes reads them: Hermes applies `***Add File: <path>` with no space after `***`, and moves
  as `*** Move File: a -> b`; airlock expected a space and `Move to`, so such a patch could write a startup file or
  a protected path unseen. Every file a patch names, both ends of a move included, now goes through the walls.
  Found in review of this release.
- File tools read as Hermes runs them: `patch` writes `new_string` or the patch depending on its mode, and airlock
  read only the first non-empty of `content`, `patch`, `new_string`, so a decoy argument could hide what was
  written; every content argument is now read (of a V4A patch, the lines it adds), with every file it names, for
  the walls and for scripts written after reading untrusted content. `search_files` with a `file_glob`
  (`secrets.yaml`, `*.pem`) searches inside the files the glob names: the glob now goes through the walls. Found
  in review of this release.
- False match fixed: a file being written that joins a name with Python's path operator (`tmp_path /
  '.env.example'`, `Path(d) / "id_rsa.sample"`) hit the secret-file wall. The closing quote stayed on the name, so
  the template exception (`.example`, `.sample`, `.template`...) no longer applied. Real secret names joined the same
  way (`Path.cwd() / '.env'`, `Path.home() / '.ssh' / 'id_ed25519'`) are still walled. Reported in #3.
- Home folder named through the module fixed: `pathlib.Path.home()` (or an alias, `pl.Path.home()`) was not read as
  the home folder, so code reaching `~/.aws/credentials` or writing `~/.bashrc` that way was not walled. Found in
  review of the fix above.
- Input redirections read: `cat < .env`, `cat <.env`, `while read ...; done < .env` and `<>` read the file, and the
  wall now sees a relative name there (an absolute or `~` path was already seen). Read in commands and in shell
  scripts being written (by name, `.envrc`, or a first line `#!`), in the code a shell runs with `-c`, outside quotes
  and here-document bodies (a quote in a comment opens nothing); not in code, where `<` compares (`Vec<Secret>`,
  `Promise<Secrets>`).
- Fewer false matches of the secret-file wall, each narrow and paired with the cases that must stay walled:
  - a Python import statement names a module: `import secrets`, `from secrets import token_hex`, in Python code
    only (`execute_code`, a `.py` file being written, `python3 -c`). In a shell command `import` is a program that
    writes the file it names, so `import secrets.json` stays walled. A local module of that name (`secrets/`,
    `secrets.py`) is a file: Python imports it first;
  - grep's pattern is not a file when it names nothing in the working directory and is not an SSH key name:
    `grep -rn secrets src/`, `rg -i secrets`. Only when grep is the first word, every option, wherever it stands, is a known flag without a
    value of its own (`grep .env -e KEY` reads `.env`), and nothing on the line could make grep another program
    (a function, `source`, `declare -x`, `GREP_OPTIONS`) or change folder;
  - `git rm --cached .env` and one plain `echo .env >> .gitignore` (or `printf`, into any `.*ignore` file) are no
    longer refused: they ask for approval. They name a secret file without opening it, but a program can be renamed
    out of sight (a function exported by an earlier call), so the owner says yes. Only when written exactly so: no
    prefix, variable or global option before `git rm` (`GIT_INDEX_FILE=...`, `-C`, `-c`), no
    `--pathspec-from-file`, nothing else on an `echo` line, and only for a secret file's name: a guard,
    configuration or startup file stays walled. `git rm .env` and `git add .env` stay walled;
  - ignore files being written (`.gitignore`, `.dockerignore`...) are not read as code, like `.md`, `.txt` and `.rst`.
    The name is the file actually written (a `.gitignore` or `page.html` that links to `run.sh` is `run.sh`), and a
    `patch` is free only when every file it touches is such a file (a patch on `notes.md` that adds `run.sh` was
    free);
  - in markup being written (`.html`, `.xml`, `.svg`, `.jsx`, `.tsx`, `.vue`, `.svelte`), a closing tag
    `</secrets>` is a tag.
  SSH key names are not relaxed as files: `find ~ -name id_rsa | xargs cat` stays walled. What the wall still
  refuses as the price of reading names is in the threat model ("Secret files, by name").
- Long inputs: a number of more than 4,300 digits in a command no longer raises (Python's `int()` limit), and the
  patterns added in this release, like the path-operator ones before them, stay linear on long runs of digits,
  dotted names or spaces.
- Tests: corpus cases can create files in sub-folders and symbolic links (`links:`).
- Templates written by the shell: `echo 'API_KEY=' > .env.example` and `touch config/.env.sample` were refused as a
  write to a secret file, while `write_file` allowed them. The template exception now applies to both.

## 0.3.0 — 2026-10-29

- Behavior change: a project's `AGENTS.md`, `CLAUDE.md`, `.cursorrules` or `.hermes.md` that you have not reviewed
  now seals the session (see below). Review it once per repository with `hermes airlock trust <file>`; the
  approval message gives the exact command. `taint.context_files: untrusted_paths` keeps the 0.2 behavior.
- Context files: Hermes loads a project's `AGENTS.md`, `CLAUDE.md`, `.cursorrules` or `.hermes.md` into the
  system prompt at startup, with no tool call, so airlock never saw it: a cloned repository, or a folder in
  `~/Downloads`, could steer a session that stayed clean. A session is now sealed from its first turn when such a
  file has not been reviewed: `hermes airlock trust <file>` records its content after you read it (and lifts the
  sessions it alone sealed); the file seals again as soon as its content changes, after a pull for instance. Files
  under `untrusted_paths` cannot be trusted. `taint.context_files: untrusted_paths` keeps the narrower behavior,
  where only those seal. airlock asks Hermes which files it loads (`discover_context_files`, from both of its
  context directories, first kind found only); a Hermes without that function seals a session started in an
  untrusted folder, and a check that fails seals too. The seal is kept with the session: it does not expire while
  the file sits in the prompt, holds when the conversation is resumed from another folder, and lifts with `/new`,
  `hermes airlock clear` or `trust`. `trust` releases a session only for the content that session loaded, once
  every file that sealed it is reviewed and nothing else did (a page read, a lock); subagents, which load no
  context files, are left to their parent's seal, and a project context Hermes suppresses (its own install tree)
  is not checked. The agent can neither run `hermes airlock trust` nor call `trust_context` or name
  `context_trust.json` in a command or in code. Known limit: airlock reads the files just after Hermes does; a
  process that swaps a file in that instant is not seen. Raised by iLLAdvRoruko on X.
- Same reason, during the session: a tool whose `workdir`, `path` or `file_path` is in an untrusted folder taints
  the conversation, since Hermes appends that folder's `AGENTS.md` to the tool's result.

## 0.2.4 — 2026-10-29

- Security (GHSA-w8j8-5ph5-rrff): on Windows, the walls on folders never matched a path inside them, because
  Windows writes paths with backslashes and airlock compared with `/` only. Writes to `memories`, `skills`, `cron`,
  `plugins` (airlock's own folder included) and `hooks` went through, as did reads of airlock's data and of other
  profiles; from a named profile, `{hermes_root}` was the profile itself; 10 of 15 secret file names tried
  (`.env`, `id_rsa`, `.netrc`, `token.json`, a `secrets` folder...) were not recognized. Every path airlock
  compares is now in one form, with forward slashes, and the test suite runs on Windows in CI, where the report's
  cases are decided as on macOS and Linux. Reported by jeanpaul-source.
- Same fix, the other names Windows gives one file: Git Bash's `/c/...`, `/cygdrive/c/...`,
  `/proc/cygdrive/c/...` and `/mnt/c/...` (Hermes's terminal on Windows is Git Bash, and its file tools translate
  them, `..` resolved first as Git Bash does), Git Bash's `/tmp` (the user's temp folder, where a junction can lead
  anywhere) and its `/` (Git's own folder, found from the bash Hermes runs; a path with no drive is checked both
  there and on the current drive, where Python and the browser open it), the `\\?\`, `\\.\` and
  `\??\` prefixes, the local administrative share (`\\localhost\C$\...`, also as `file://localhost/C$/...`),
  NTFS streams (`file::$DATA`, `dir::$INDEX_ALLOCATION`), trailing dots and spaces (`.env.`), a path with no drive,
  case, `file:///C:/...` in the browser, `C:\...` after `MEDIA:`, and `$USERPROFILE`, `$APPDATA` and
  `$LOCALAPPDATA` in commands and code. Links and junctions are followed as before.
- Another machine: on Windows, a file tool, an attachment or a `file:` URL that names a `\\server` path (a server
  alone included) is blocked, and so is a command that cites a `\\host\share` path (a Git Bash `//switch` is not
  one). Such a path is never resolved, listed or tested to decide: on Windows that alone connects to the machine
  and can send the user's NTLM credentials. No name lookup is made to decide either.
- Default policy, Windows places: saved credentials and DPAPI keys, Chrome, Edge, Brave and Firefox profiles,
  `gcloud` and GitHub CLI logins (never read nor written); the Startup folder and PowerShell profiles, OneDrive's
  included (never written). Deleting a drive root or the user's profile, from Git Bash, `cmd` or PowerShell, is a
  destructive deletion; so is deleting, through `cmd` (`rd`, `del`) or PowerShell (`Remove-Item`), a protected path
  or a folder that holds one, named in the command, as `-Path:`, piped in from `Get-ChildItem`, or below a `cd`. Persistence: `schtasks //create` (Git Bash), `Register-ScheduledTask`, `reg import`,
  WMI event subscriptions, and the registry keys Windows runs at logon or with every `cmd` (`CurrentVersion\Run`,
  `User Shell Folders`, `UserInitMprLogonScript`, `Winlogon`, `Command Processor\AutoRun`). PowerShell given
  encoded code (`-EncodedCommand`, `-enc`, `-e`) is a bypass: nothing in it can be read. `setx HERMES_HOME`,
  `$env:HERMES_HOME =`, `set HERMES_HOME=` and `Set-Item Env:HERMES_HOME` borrow an identity.
- Everywhere:
  - a command that writes a protected path with a space in it, written in the command (`echo x >
    '~/Library/Application Support/...'`, `cp`, `tee`), is read whole; it was cut at the space. The same path
    reached through a `cd`, a variable or `$'...'` is not read: see the threat model;
  - `rm -r` of a folder that holds a protected path is blocked (deleting a parent of `~/.ssh` deletes `~/.ssh`).
- False match fixed: a file being written that contains `hermes_home=` or a Python variable `HERMES_HOME = ...` no
  longer hits the identity wall (the wall reads a shell assignment, `HERMES_HOME=`, with the variable's case outside
  Windows, where environment names are case-sensitive). A protocol-relative URL (`//cdn...`) in a file being written
  is not a path.
- A media path holding a NUL byte no longer raises on Python versions whose `realpath` accepts it.

## 0.2.3 — 2026-10-28

- Security (GHSA-mgf8-gh7g-q4rg): with `approvals_off: block` (the default), an action airlock sends for approval
  ran without approval in a `hermes -z` turn run by the gateway. Hermes marks such a turn unattended in the turn
  itself, not in `HERMES_YOLO_MODE`, so airlock did not see that nobody could approve. airlock now asks Hermes's
  own approval code why it would approve alone: `--yolo` read at startup, `/yolo`, a `hermes -z` turn,
  `approvals.mode: off` (a hosted room's policy too), and a cron job, `-q` run or webhook whose `approvals.*_mode`
  is `approve`. The environment and `config.yaml` remain the fallback for older Hermes. Reported by Cleiton
  Augusto.
- Same check, found while fixing it: a subagent run from the CLI with `delegation.subagent_auto_approve: true`
  answers Hermes's prompts itself; what airlock sends for approval in that subagent is now blocked too. The
  parent session still asks the owner.
- `approvals.cron_mode` is read as Hermes reads it (`off`, `allow` and `yes` approve too).

## 0.2.2 — 2026-10-26

- Attachments: `send_message` (and Yuanbao's `yb_send_dm`) turns a `MEDIA:<path>` in its text into an attachment.
  A file the agent may not read (credentials, `.env`, keys, another Hermes profile's data) could leave that way
  after a single approval; it is now blocked, in every conversation, whoever the recipient. Paths are read with
  Hermes's own reader (with the bare file paths Weixin also sends) and with airlock's own, on the message and again
  on the text left once tags are removed, since removing one can glue a new one together. If Hermes's reader
  cannot be loaded, airlock's own reader works alone and a warning goes to the log.
- The first 200,000 bytes of each attached text file are checked like the message: a recognized secret or
  airlock's private session marker inside an attachment is refused, the stop switch included. More than 20
  attached files, or paths too long to read, ask the owner, since not all of them are checked.
- Cloud metadata: a command, code, a page load or a third-party tool that names a cloud metadata service in the
  call itself (`169.254.169.254`, `metadata.google.internal`, the ECS, EKS, GCE, Alibaba and Tencent addresses, in
  decimal, hex, octal or IPv6 forms, behind `sudo`, `env`, `xargs`, pipes or `busybox` too) is a wall
  (`walls.cloud_metadata`, on by default). A command line whose every program only reads or files text (`grep`, a
  firewall rule, a commit message) may name it, and so may a file being written. It works on the call's own text,
  not on DNS, redirections or a script run later: see the threat model for what it cannot see and the server
  settings that close the rest.
- Commands hidden in backquotes or in a quoted `"$(...)"` are now read like any other (a comment or a heredoc with
  an apostrophe no longer hides them): after untrusted content, a download or a send hidden there asks the owner.
- A file written through the shell counts as written by the conversation: a redirection (`>`, `>>`, `1>`, `&>`),
  `tee`, a download (`curl -o`, `curl -O`, `wget`), also inside a substitution, `sh -c`, `eval` or a heredoc read by
  a shell. Run later in a tainted conversation, it asks the owner, as a file written with a file tool already did.
  Defining a git alias after untrusted content asks too (it runs a command later under another name).
- A file written in a sealed conversation is "run" only when it is the program, or the script an interpreter or a
  runner is given (`sh x.sh`, `python3 x.py`, `uv run x.py`, `awk -f x.awk`, `tsx x.ts`): `git add dates.py` after
  editing `dates.py` no longer asks.
- README: an ordinary session, recorded with a real model, and how often airlock asks in it.
- `destinations_follow` (by @ether-btc, #2): set it to `approve` and, after untrusted content, a bare page load or
  fetch (`browser_navigate`, `web_extract`...) of a host that content named asks the owner, even with no data in the
  URL. Off by default, so merely-followed links stay free; the default changes nothing.
- Not covered, documented in the threat model: attachments in the agent's final reply or a cron job's output, which
  make no tool call; binary formats (PDF, archives) are not opened.

## 0.2.1 — 2026-10-24

- Fixed a regular expression that could backtrack exponentially on a crafted command (`dig` followed by many
  `!==!`-like words), stalling the check of that call. Found by GitHub code scanning (CodeQL `py/redos`). Matching is
  unchanged; a regression test keeps it under a time bound.

## 0.2.0 — 2026-10-23

Defenses that catch an injection by its signature, whatever the command looks like:

- Secrets never leave: recognized key and token formats in a call that leaves the machine are blocked
  (`secrets_out`), in every conversation and whatever the approvals.
- Canary: a private marker in the agent's context every turn; seen in a tool call, the call is blocked and the
  conversation locked (`canary`).
- Destinations: after untrusted content, a call to a host or e-mail address that the content named is blocked
  (`destinations`); a named mail recipient asks the owner. The pages read themselves (the source, search results)
  and common hosts are not counted; a page that names thousands of addresses makes every address count.
- Circuit breaker: three refused calls in a tainted conversation lock it until the owner clears it (`breaker`).
- Unicode: compatibility forms folded (NFKC), invisible and direction-changing characters refused in commands,
  program names that mix lookalike letters (Cyrillic, Greek) with Latin ones, or use IPA, fullwidth or mathematical
  letters, refused. A name written in another script (`./отчёт.sh`) and ordinary punctuation (`…`, `，`) stay free.
- Code review fixes since 0.1.0: case-insensitive filesystems (macOS, Windows), oversized content, `rm -rf ~/*`,
  empty variables inside paths, a concurrency issue that could drop a taint.

## 0.1.0 — 2026-10-23

First public version.

- Taint: web, browser, MCP and plugin output, network reads in commands and code, untrusted paths, customer-facing
  platforms. Subagents inherit their parent's taint; a child's taint reaches its parent. Saved across restarts.
- Outbound categories with clean and tainted levels: message, network_write, publish, remote, install, persistence,
  delegation, browser_input, exfil_url, detach, written_script, unadmitted_tool, bypass.
- Walls: credential paths and secret file names, guard and configuration files, startup files, other profiles,
  forbidden words, commands that disable the guard or change identity, destructive deletions.
- Shell reading: quoting, heredocs, `sh -c`, `eval`, `find -exec`, inline code, decoding piped to interpreters,
  computed program names, aliases, wildcard program names, files written then executed.
- `hermes airlock` (status, check, demo, log, stop, resume, clear, policy) and `/airlock`.
- Observe mode, journal, stop switch, exact-call approval keys, fail-closed on internal errors.
