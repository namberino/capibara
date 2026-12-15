# Capibara pack index

This repository lists rule packs for [Capibara](https://github.com/namberino/capibara), so that people can find packs and install them by name. Each file in `packs/` describes one pack: where its Git repository is and which keys sign its releases. The packs themselves stay in their authors' repositories.

## Using the index

```
capibara index update
capibara index search network
capibara pack add example_net
```

`capibara index update` gets the newest copy of this repository, `capibara index search` lists the packs whose name, description, or tags contain the words, and `capibara pack add` installs a pack by name, with an optional version requirement such as `example_net@^1.2`. When an entry lists keys, Capibara trusts them to sign that pack when it first installs it, so `capibara pack add --require-signature` accepts it. Later versions must be signed by the same key, or by one that the user trusts, even if the entry changes.

## Adding a pack

A pack can join the index when:

- Its Git repository is public, and its tags name its versions, such as `v1.2.0`.
- `capibara pack lint` reports no errors, and `capibara pack test` passes.
- Its `pack.toml` names a license.
- Its rules describe what programs do, so that analysts can understand and act on the matches. Packs that exist to harm people don't belong here.

To add a pack, open a pull request that adds `packs/NAME.toml`, where NAME is the pack's name:

```toml
name = "example_net"
description = "Network capabilities of Windows programs."
git = "https://github.com/example/capibara-example-net"
authors = ["Example Author"]
license = "Apache-2.0"
tags = ["network", "windows"]
keys = ["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA... example"]
```

The `keys` field is optional but recommended: it lists the Ed25519 public keys that sign the pack's releases with `capibara pack sign`. Use the key you sign Git commits with, which GitHub shows at `https://github.com/NAME.keys`, so that reviewers can see that the key is yours. To change keys later, open a pull request that changes the list.

The checks of the pull request run `capibara index check`, then install the pack from the index and run its lint and tests. A maintainer reviews the entry and the pack before merging.

## Format

`index.toml` names the format of the index, which Capibara checks before it reads the entries. Each entry has these fields:

| Field | Required | Meaning |
|---|---|---|
| `name` | Yes | The pack's name, as its `pack.toml` gives it. The file is named after it. |
| `description` | Yes | What the pack's rules find, in one sentence. |
| `git` | Yes | The `https://` URL of the pack's Git repository. |
| `authors` | No | The authors. |
| `license` | No | The license, as an SPDX expression. |
| `tags` | No | Words to find the pack by. |
| `keys` | No | The Ed25519 public keys that sign the pack's releases, in OpenSSH's format. |
