+++
title = "Install and build"
description = "Build RustyGet from source on Linux or macOS with Just and the pinned Rust toolchain, then run it as a service."
eyebrow = "Get started"
lede = "RustyGet is not ready for production use and has no release packages of its own yet. Building it requires compiling from source and understanding the codebase."
+++

> [!CAUTION] Not ready for production use
> RustyGet is not ready for production use. NZBGet is being completely rebuilt from the ground up across all areas of downloading and processing, and this repository is in active development. RustyGet has no installers, Docker images, or NAS packages of its own yet.
>
> For production use today, use the [NZBGet fork release bundle (`dupe-article-fallback-b4618ca`)](https://github.com/Appz4Fun/RustyGet/releases/tag/dupe-article-fallback-b4618ca) or rebuild NZBGet with [`nzbgetcom/nzbget#850`](https://github.com/nzbgetcom/nzbget/pull/850).
>
> Anyone who downloads RustyGet must compile it from source themselves and fully understand the codebase to get it working.

## Requirements

| Tool or library | Version | Notes |
|---|---|---|
| `just` | any current | Command runner used for building, testing, and packaging (`justfile`). |
| C compiler and linker | any current GCC or Clang | Rust links with it, and the `zstd` crate builds the C zstd library with it. No C++ is compiled. |
| `mold` | any current (Linux only) | The linker for Linux builds, set in `.cargo/config.toml`. A Linux build without `mold` stops with an install hint. macOS uses Apple's linker. |
| Rust | 1.99.0 | Pinned in `rust/rust-toolchain.toml`. With rustup, the right toolchain installs itself on the first build. |
| OpenSSL | any current | For encrypted news-server and HTTPS connections |

RustyGet needs no `par2`, `unrar`, or `7z` program: par2 repair and archive extraction are built in.

### Install the libraries

Debian 13 and Ubuntu 24.04:

```bash
sudo apt install just build-essential pkg-config libssl-dev mold
```

macOS with Homebrew:

```bash
xcode-select --install
brew install just openssl
```

### Install Rust

Install rustup from [rustup.rs](https://rustup.rs), then check that `cargo` is on your path:

```bash
cargo --version
```

You don't need to pick a version. The repository pins Rust 1.99.0, and rustup installs it the first time the build runs `cargo` inside `rust/`.

## Build

```bash
git clone https://github.com/Appz4Fun/RustyGet.git rustyget
cd rustyget
just build
```

The release binary is `build/release/rustyget`.

The configuration template is `rustyget.conf` in the repository.

To install RustyGet system-wide into `/usr/local/bin`, with the web interface and the configuration template in `/usr/local/share/rustyget`, run these commands from the repository. The `sed` command points the template's `WebDir` and `ConfigTemplate` at the installed files, as `just install` does:

```bash
sudo install -d /usr/local/bin /usr/local/share/rustyget /usr/local/etc
sudo install -m 755 build/release/rustyget /usr/local/bin/rustyget
sudo cp -R webui /usr/local/share/rustyget/
sed -e 's|^WebDir=.*|WebDir=/usr/local/share/rustyget/webui|' \
    -e 's|^ConfigTemplate=.*|ConfigTemplate=/usr/local/share/rustyget/rustyget.conf|' \
    rustyget.conf | sudo tee /usr/local/share/rustyget/rustyget.conf > /dev/null
[ -e /usr/local/etc/rustyget.conf ] || sudo install -m 600 /usr/local/share/rustyget/rustyget.conf /usr/local/etc/rustyget.conf
```

> [!WARNING] Upgrades: keep your configuration file
> Overwriting `/usr/local/etc/rustyget.conf` with the default template loses your servers and settings. The last command copies the template only on a first install. `just install-conf` overwrites the file every time, so don't use it for an upgrade.

To copy the binary, the template as `rustyget.conf.template`, the web interface, and the README into a local folder (`~/Documents/rustyget` by default), run:

```bash
just package
```

To run RustyGet as your own user with a private configuration file:

```bash
[ -e ~/.rustyget ] || install -m 600 rustyget.conf ~/.rustyget
```

The test keeps an existing `~/.rustyget` when you run the steps again for an upgrade.

### Build recipes

| Recipe | Effect |
|---|---|
| `just build` | Builds the optimized release binary at `build/release/rustyget`. `just release` does the same. |
| `just debug` | Builds the debug binary at `build/debug/rustyget`. |
| `just test` | Runs the Rust unit tests (`just test-rust`) and the daemon tests (`just test-daemon`). |
| `just check`, `just clippy`, `just fmt` | Type-checks, lints, or formats the Rust crate. |
| `just package [dest]` | Builds and copies `rustyget`, `rustyget.conf.template`, `webui/`, and the README into a folder. |
| `just install [prefix]`, `just uninstall [prefix]` | Builds and installs, or removes, the binary, web interface, documents, and template under a prefix, `/usr/local` by default. |
| `just install-conf [prefix]` | Writes `rustyget.conf` into `prefix/etc`, replacing any file there. |
| `just clean` | Deletes the build output. |

## First start

Copy the default configuration, then start RustyGet in the foreground from the source tree to check it:

```bash
[ -e ~/rustyget.conf ] || install -m 600 rustyget.conf ~/rustyget.conf
build/release/rustyget -c ~/rustyget.conf -o WebDir="$PWD/webui" -o ConfigTemplate="$PWD/rustyget.conf" -s
```

Downloads go under `~/downloads` until you change `MainDir`. The template ships with `Server1.Active=no`, so nothing downloads until you add and turn on a news server.

Then open the web interface at `http://<host>:6789`. The default login is `rustyget` with the password `tegbzn6789`. Change it in **SECURITY** before you expose the port. [Quick start](quick-start.md) walks through the first settings.

If the terminal interface can't open your terminal, add `-o outputmode=log`.

## Run as a service

On Linux with systemd, run RustyGet as its own user. Create the user with a home directory, which becomes the base of the default `MainDir`, `~/downloads`, and give it the installed configuration file, which the web interface writes to:

```bash
sudo useradd --system --create-home --home-dir /var/lib/rustyget rustyget
sudo chown rustyget: /usr/local/etc/rustyget.conf
sudo chmod 600 /usr/local/etc/rustyget.conf
```

The file holds your news-server passwords and API keys once you save settings, so only the service user may read it.

Then add a unit such as `/etc/systemd/system/rustyget.service`:

```ini
[Unit]
Description=RustyGet Usenet downloader
After=network-online.target
Wants=network-online.target

[Service]
User=rustyget
Group=rustyget
Type=forking
ExecStart=/usr/local/bin/rustyget -D -c /usr/local/etc/rustyget.conf
ExecStop=/usr/local/bin/rustyget -Q -c /usr/local/etc/rustyget.conf
Restart=on-failure

[Install]
WantedBy=multi-user.target
```

Start it with `sudo systemctl enable --now rustyget`. These paths assume `/usr/local`; adjust them if you installed into another prefix.

On other systems, start RustyGet with `rustyget -D` from your init system and stop it with `rustyget -Q`.

## Use an existing configuration

RustyGet reads an existing `nzbget.conf`, queue and history as they are, so you can point it at a setup you already have.

1. Stop the program that uses them.
2. Back up the queue directory (`QueueDir`) and `nzbget.conf`.
3. Start RustyGet with the same configuration file, or rename it to `rustyget.conf`. Without `-c`, RustyGet reads `nzbget.conf` only when it finds no `rustyget.conf`, and logs a notice when it does.

RustyGet keeps its own extra data, such as stream-repair progress and recovery counters, in a trailer of the queue files.

Options that your configuration file doesn't list take RustyGet's built-in values, and those turn duplicate fleets on: `DupeArticleFallback=live`, `DupeStreamDecompress=yes`, `DupeBorrowFirst=yes`, `DupeWatch=yes`, and `HealthCheck=dupe`. To keep the old behavior, set those options in the file; [Duplicate fleets](duplicate-fleets.md) explains each one.
