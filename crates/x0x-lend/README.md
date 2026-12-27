# x0x-lend

Lends a model that runs on your computer to a friend over
[x0x](https://github.com/saorsa-labs/x0x), and lets you use one of theirs. No
server in between, no account and no key to pass on.

It is small on purpose: the loans of `x0x-symphony`, without its jobs. Apps run it
and read its answers, which are one JSON value each. MootStone does.

## Lending

```sh
x0x-lend background on
x0x-lend models
x0x-lend lend --model deepseek-v4.1-flash --to Rowan --days 30 --requests 200
x0x-lend loans
x0x-lend pause
x0x-lend unlend 1a2b3c4d
```

- Your friend reaches this one model and nothing else on your computer.
- You could read what they send, because your computer works on it. Tell them.
- There is always a limit for each day. All friends share one place in the queue, and
  one answer takes at most 10 minutes.
- On its battery your computer answers nobody, unless you allow it with
  `x0x-lend battery yes`.
- `unlend` cuts your friend off at once.

## Your own machines

```sh
x0x-lend home on
x0x-lend home
x0x-lend home off
```

Your other machines, those with the same owner, can then use every model that runs
here, through port 28000. They need no key and have no limit. They go before friends,
and `pause` and the battery do not stop them. Friends cannot reach this port, and web
pages are refused. It is off until you say `on`.

## Borrowing

```sh
x0x-lend offers
x0x-lend look 9f8e7d6c
x0x-lend take 9f8e7d6c --model deepseek-v4.1-flash --as deepseek
x0x-lend agent make wren --loan deepseek --x0x-program ~/.local/bin/x0x
x0x-lend leave deepseek
```

- `take` has x0x know the lender, and expect them on that one machine. Their messages
  reach you from then on. They do not become *trusted*, so they cannot start your
  agents. `leave` undoes it.
- An agent made this way talks and has no tools. Only you and your own agents can
  write to it. When the loan is over it says so, and never uses another model.
- What looks like a password or a key is not sent. This is a net for mistakes and
  finds only known kinds.

## What x0x needs

Both sides need an owner (`x0x user-id create --phrase`) and this in x0x's
`connect-acl.toml`, followed by a restart. It lets no friend in by itself: `lend` does
that, for one port and one friend.

```toml
[connect]
enabled = true

# Without this, x0x 0.69 stops keeping your own machines in step.
[[connect.allow]]
description = "my own machines"
principal = "owner"
targets = ["127.0.0.1:28000-28999"]
```
