# 1. Install ORCA

You need two things: ORCA itself, and the crawlers that it runs. ORCA works on Linux, macOS and Windows, on Intel, AMD and ARM processors.

## 1. Get ORCA

Choose one of three ways: [install it with Go](#install-it-with-go), [download it](#download-it) or [build it from source](#build-it-from-source).

### Install it with Go

Install [Go](https://go.dev/dl/) 1.26 or later, then run this on Linux, macOS or Windows:

```sh
go install github.com/8GROPHY/orca/cmd/orca@latest
```

Go downloads ORCA from GitHub, builds it and puts the program into `go/bin` in your home directory. You do not need to clone the repository, and you need no C compiler. [Add that folder to your `PATH`](#add-a-folder-to-path), then check that it works:

```sh
orca version
```

Good to know:

- Write `8GROPHY` in capitals. GitHub accepts small letters, but Go stops with `module declares its path as: github.com/8GROPHY/orca`.
- Keep `/cmd/orca` at the end. Without it, Go reports that the module `does not contain package github.com/8GROPHY/orca`.
- `@latest` installs the newest release. As long as there is no release, it installs the current state of `main`, and `orca version` shows a date and a commit instead of a version number.
- For one particular version, write its tag or commit instead of `latest`. `@main` is the newest state of development.

### Download it

Open the [releases page](https://github.com/8GROPHY/orca/releases) and take the archive for your system. If there is no release yet, use one of the other two ways.

**Linux.** For ARM, write `arm64` instead of `amd64`:

```sh
sha256sum --check --ignore-missing checksums.txt
tar -xzf orca_*_linux_amd64.tar.gz
sudo install -m 755 orca_*_linux_amd64/orca /usr/local/bin/orca
```

**macOS.** For a Mac with an Intel processor, write `amd64` instead of `arm64`:

```sh
shasum -a 256 --check --ignore-missing checksums.txt
tar -xzf orca_*_macos_arm64.tar.gz
sudo mkdir -p /usr/local/bin
sudo install -m 755 orca_*_macos_arm64/orca /usr/local/bin/orca
```

**Windows**, in PowerShell:

```powershell
Get-FileHash .\orca_*_windows_amd64.zip      # compare with checksums.txt
Expand-Archive .\orca_*_windows_amd64.zip -DestinationPath .
```

Move the folder to a place where it can stay, and [add it to your `PATH`](#add-a-folder-to-path).

The binaries are not signed. If macOS refuses to open a download that you verified, allow it under System Settings > Privacy & Security. On Windows, SmartScreen may show a warning.

### Build it from source

Install [Go](https://go.dev/dl/) 1.26 or later and Git, then run:

```sh
git clone https://github.com/8GROPHY/orca.git
cd orca
go build -o orca ./cmd/orca
```

On Windows, write `-o orca.exe`. Move the file to a folder on your `PATH`, for example with `sudo install -m 755 orca /usr/local/bin/orca` on Linux and macOS.

## 2. Install the crawlers

ORCA does not include them. With Go installed, run:

```sh
go install github.com/projectdiscovery/katana/cmd/katana@v1.9.0
go install github.com/jaeles-project/gospider@v1.1.6
go install github.com/projectdiscovery/urlfinder/cmd/urlfinder@v0.0.3
```

| Tool | What it does for ORCA | Contacts the target |
|---|---|---|
| Katana | Follows links, reads scripts, and can drive Chrome | Yes |
| GoSpider | Follows links with other rules, so it finds other pages | Yes |
| URLFinder | Asks web archives for old and forgotten URLs | No |

Good to know:

- Katana needs Go 1.27.4 or later and a C compiler, such as `gcc` on Linux, the Xcode command line tools on macOS, or [MinGW-w64](https://www.mingw-w64.org/) on Windows. The projects also publish ready-made binaries.
- Go puts the programs into `go/bin` in your home directory. [Add that folder to your `PATH`](#add-a-folder-to-path).
- You do not need all three. Katana alone is enough to start. Name the ones that you have with `--tools`, for example `--tools katana`.
- Antivirus software sometimes flags security tools. Check such a file with its authors or your antivirus vendor before you allow it.

Chrome is only needed for [`--headless`](scanning.md#pages-that-need-a-browser).

### Add a folder to PATH

**Linux and macOS.** Add this line to `~/.bashrc` or `~/.zshrc`, then open a new terminal:

```sh
export PATH="$PATH:$HOME/go/bin"
```

**Windows.** Open Start, search for "environment variables", choose "Edit environment variables for your account", select `Path`, then Edit > New, and enter the folder. Open a new terminal afterwards.

If you prefer not to change `PATH`, name the location of a crawler in the [configuration](configuration.md#tools).

## 3. Check the installation

```sh
orca doctor
```

```
CHECK              RESULT  DETAIL
configuration      ok      built-in defaults
database           ok      /home/you/.local/share/orca/orca.db
gospider           ok      v1.1.6 at /home/you/go/bin/gospider (active)
katana             ok      v1.9.0 at /home/you/go/bin/katana (active)
urlfinder          ok      v0.0.3 at /home/you/go/bin/urlfinder (passive)
external sources   ok      15 of 62 can be asked; see: orca sources list
chrome (optional)  ok      not found; only needed for --headless
```

`PROBLEM` beside a crawler means that ORCA did not find it, or that the installed version lacks an option that ORCA needs. You can go on without it if you leave it out with `--tools`. The command ends with exit code 1 if there is any problem.

## Complete commands with the Tab key

ORCA can complete commands and options in your shell. For Bash, add this line to `~/.bashrc`:

```sh
source <(orca completion bash)
```

`orca completion zsh`, `fish` and `powershell` do the same for other shells. Each has instructions under `--help`.

## Update ORCA

```sh
orca -update
```

```
Downloading orca_0.3.0_linux_amd64.tar.gz (7.1 MB)
ORCA is updated from 0.2.0 to 0.3.0.
Program:  /usr/local/bin/orca
Changes:  https://github.com/8GROPHY/orca/releases/tag/v0.3.0
```

It does not matter how you installed ORCA. It asks GitHub for the latest release, downloads the archive for your system, and compares it with the release's `checksums.txt`. Then it starts the new program once, and puts it in the place of the old one only if it works. If anything fails, the old program stays.

Good to know:

- **While there is no release**, ORCA builds the newest state of `main` instead. This needs [Go](https://go.dev/dl/) 1.26 or later and takes a few minutes the first time.
- ORCA never goes back to an older version. If yours is newer than the latest release, for example because you built it from `main`, nothing changes. `go install github.com/8GROPHY/orca/cmd/orca@main` gets the newest state of development.
- If the program is in a folder that belongs to the system, such as `/usr/local/bin`, write `sudo orca -update`. On Windows, open the terminal as administrator.
- On Windows, a file `.orca.exe.old` stays beside the program until you start ORCA the next time.
- A running `orca monitor` keeps the old version until you start it again. Do that after an update.
- The checksum shows that the download is complete and unchanged. It is not a signature: you still trust GitHub and the ORCA project.
- The crawlers are separate programs. Update them with the [commands above](#2-install-the-crawlers).
- Your ORCA does not know `-update` yet? Install it once more the way you did at first.

A newer version updates the database when you first use it, and an older version cannot open it afterwards. Copy `orca.db` first if you may want to go back.

## Remove ORCA

Delete the `orca` file and the folder `.local/share/orca` in your home directory. That folder holds the database with all programs and runs. Your result files are where you wrote them.

---

[Manual](README.md) · Next: [Your first scan](first-scan.md)
