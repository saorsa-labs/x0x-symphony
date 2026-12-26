# x0x-symphony-runner-agent

Runs a coding agent for x0x-symphony inside a deny-by-default sandbox. The
agent can change its workspace and nothing else, reaches a model only through a
gateway, and never holds the real sign-in.

It works on macOS. On other systems it refuses to start an agent; it never falls
back to running one without the sandbox.

## Use

See what this machine has:

```text
x0x-symphony agents
```

Then name an agent in the workflow:

```yaml
runner:
  kind: agent
  agent: grok
```

A workflow may also set `turn_timeout_ms`, `permissions` and `job`, but only to
tighten them. Everything else belongs to the owner of the machine, because a workflow
can arrive with somebody else's repository.

Workflow hooks run outside the sandbox, in a folder the agent has changed. A
workflow that has hooks is therefore refused, unless `agents.yaml` says
`allow_workflow_hooks: true`. Say so only if you trust every workflow you run.

Built in are `grok`, `claude`, `agy` (Antigravity) and `pi` for local models.

## Claude and Antigravity

Both need an API key, and what they do is billed to it. Neither vendor lets
another product use the sign-in of a subscription
([Anthropic](https://code.claude.com/docs/en/legal-and-compliance),
[Google](https://antigravity.google/terms)), so this one never does. Set a limit
on `tokens` before you start: a job may make 150 requests unless you say less.

Make the key at <https://platform.claude.com> for `claude`, or at
<https://aistudio.google.com> for `agy`. Then save it in a file that only you can
open, with an editor so that it does not stay in your shell's history:

```text
mkdir -p -m 700 ~/.config/x0x-symphony/keys
(umask 077; touch ~/.config/x0x-symphony/keys/anthropic)   # or: gemini
```

`x0x-symphony agents` says what is still missing. The agent never sees the key.

`claude` runs with `--bare` and `--disable-slash-commands`: it does not read the
project's `CLAUDE.md`, hooks, plugins or skills, which can come from somebody
else. To have them read, set `args` for `claude` in `agents.yaml` without these.

`agy` only starts if it may open a port. macOS cannot refuse the callers, so
while a job runs others on your network can connect to that port, or to another
one that the agent opens. An agent that is misled, by a text in the project for
example, could give them the project. Programs on this machine can connect too.
If you accept that:

```yaml
agents:
  agy:
    listen: allow
```

## `agents.yaml`

The owner's file, `agents.yaml` in the daemon's data folder, is merged over the
[built-in agents](src/agents.yaml). It must belong to the owner and not be
writable by anyone else. To use a local model with the built-in `pi` agent:

```yaml
agents:
  pi:
    model:
      url: http://127.0.0.1:8080/v1
      id: my-model
```

A new agent needs a program and a protocol:

| Key | Meaning |
| --- | --- |
| `programs`, `search` | Program names or absolute paths, and folders to look in besides `PATH` |
| `protocol` | `acp`: Agent Client Protocol, one long session. `lines`: one command per turn, prompt on standard input |
| `output` | For `lines`: plain text, or which JSON lines carry text, tool use and errors |
| `later_args` | For `lines`: more arguments after a turn that went well, so that the agent goes on where it was |
| `choose_model` | For `acp`: ask the agent for `model.id` when it starts. If it does not know it, the job does not start |
| `args`, `env`, `home_files` | May contain `{gateway_url}`, `{gateway_token}`, `{model_url}`, `{model_id}`, `{home}`, `{workspace}` |
| `model` | `url`, `id`, `api` and `sign_in`. A new `url` never keeps the old address's `sign_in`. `also`: other models of the same server that the agent may ask for. `hosted_tools`: see [Provider's tools](#what-holds-the-agent) |
| `model.api` | `openai` (the default), `anthropic` or `gemini`. Decides where the key goes and how a request is read |
| `model.sign_in` | `from: none`, `from: file` (a file with an API key and nothing else) or `from: json_file` (a field in a vendor's file). `renew`: what to tell you when it is refused |
| `listen` | Whether it may open ports: `never` unless set, `ask` (it needs to, and does not start until you decide) or `allow` |
| `job` | What one job may use, see below |
| `allow`, `forward_headers` | Requests and extra headers that the gateway passes on. A query has to match exactly. `{model}` in a path stands for one of the agent's models |
| `hosts` | Other hosts the agent may reach, by name |
| `read_only` | Extra folders it may read |
| `permissions` | Kinds of permission request answered with yes. Empty unless set |

## What one job may use

```yaml
agents:
  pi:
    job:
      minutes: 60        # time that the agent may run
      model_calls: 150   # requests to the model, failed and refused ones too
      tokens: 2000000    # no limit unless set
```

The first two are the defaults. They hold for the whole job: retries and restarts
of the daemon go on counting where the last attempt stopped. The count is kept in
`jobs/` in the data folder, where the agent cannot reach it. It starts from
nothing once the agent's work has been handed over.

At a limit the agent is stopped and the job is paused, not failed: nothing is
tried again, and the copy with the work so far is kept. The issue is `blocked` and
waits for you. To let it use as much again and go on from that copy:

```text
x0x-symphony resume ISSUE
```

`x0x-symphony tasks --id ISSUE` says why it waits.

If the issue came from somebody else, approve it again with
`x0x-symphony approvals approve`.

- **Tokens** are counted by the gateway from what the model server says. The size
  of an answer is known only at its end, so the last one can go over the limit.
  Text that a provider reads from its cache counts in full, though it costs less.
  With this limit the agent gets one answer at a time, and the job pauses if an
  answer ends without a number. That also happens when the agent hangs up, or
  the daemon stops, in the middle of an answer.
- **Money** is not counted. Prices differ by provider and change.
- **Other machines** count for themselves. In a shared project another worker may
  take a resumed job. It has its own allowance, and not this copy.
- **Many jobs** each have their own allowance. There is no limit per day yet.
- `minutes` holds for every agent. The other two need `model`: what an agent does
  through `hosts` is not counted, so do not list a model's address there.
- Each attempt's proof folder has the terms and what was used in `activity.jsonl`.

## What holds the agent

- **Files.** It can read its own program, ordinary system files and tools, and
  write its workspace and a private home that is deleted when the session ends.
  It cannot read the sign-in file, other terminals, or change the workspace's own
  git hooks and git configuration.
- **Checks.** Validation commands and the list of changed files come from the
  agent's work, so they run in the same sandbox, without any network.
- **Network.** It can connect to at most two ports on this machine, both opened
  for this session: the gateway and, if `hosts` is set, a proxy that connects
  only to those names and never to a private address.
- **Sign-in.** The gateway checks a token that is good for this session only and
  replaces it with the real sign-in, which it reads for each request. If the
  model refuses the sign-in, the session ends and says so. The gateway never
  renews one.
- **Models.** A request has to name `model.id` or a model in `model.also`. Others
  are refused and recorded.
- **Provider's tools.** A model's provider can search the web, open links or run
  code for the agent, and a hostile agent could send the project anywhere that
  way. So the gateway refuses requests for tools that do not run on this machine,
  and for links that the provider would open. `model.hosted_tools: true` allows
  them. New kinds of tool are refused until they are known here. A plain switch
  in a request, or a feature turned on by a header such as `anthropic-beta`, is
  refused only if its name is known, so be careful with providers that have many.
- **Failed requests.** If the last request for `model.id` was answered with an
  error, or its answer broke off, the turn has failed, whatever the agent says.
- **Missing model.** If the model server answers "not found", the gateway asks it
  which models it has. If the turn then fails, the result names the missing model
  and those on offer or, when there is no list, says what to check.
- **Stop.** The ways out close first. Then a helper inside the sandbox kills
  everything the agent started, including detached processes, and the result says
  whether that is confirmed. An agent that attacks the helper is stopped, and
  its stop is reported as not confirmed.

Permission answers are for convenience and for the record. They are not a
security boundary, because an agent may not ask.

## Lending a model

You can lend a model on this machine to a friend who also uses x0x:

```bash
x0x-symphony lend MODEL --to FRIEND --days 30 --requests-per-day 200
x0x-symphony loans
x0x-symphony unlend ID
```

`FRIEND` is an x0x agent id or the name of a contact. The command shows the terms
and asks once. If the friend's machine is off, that can take up to 45 seconds, and
x0x tells them once they are back. Both machines need three things from x0x, and `lend` says so when
one is missing on yours:

- an owner: `x0x user-id create`, then restart x0xd (only the lender),
- `enabled = true` under `[connect]` in x0xd's `connect-acl.toml`, then restart
  x0xd,
- the friend trusts the lender's agent: `x0x trust set AGENT trusted`. The lender
  does not have to trust the friend.

What the friend gets:

- **One port, one model.** Each loan has a port of its own on this machine, and an
  x0x grant for this friend and this port only. Behind it are `GET /loan` (the
  terms), `GET /v1/models` (this model) and `POST /v1/chat/completions`, all with
  the loan's key.
- **Plain requests.** A request is built anew from the fields that are known to be
  harmless, so the server's own switches stay out of reach. Links and tools that
  the server would run are refused. An answer can be asked to have at most 16384
  tokens. Of the answer, its choices and its token counts go on, but not the
  model's file name or the server's version and settings. If a request does not fit
  the model's context window, the friend's agent hears so. Some agents then shorten
  their history and go on, as pi does.
- **Taking turns.** Lent models work on one request at a time, for all friends
  together. Others wait up to two minutes. One answer takes half an hour at most, and a
  friend who stops reading it for a minute loses it.
- **Daily limits.** Requests and tokens are counted from midnight UTC. An answer
  that broke off, or whose server does not state its tokens, counts as a long one.
  What a friend asks is neither logged nor saved; only the counts are.
- **An end.** `unlend` closes the port first, so a running answer stops too, and
  then has x0xd forget the loan, which is tried until it works. Revoking the grant
  in x0x also ends the loan, within half a minute.

What to know:

- Only a model server on this machine can be lent, and Ollama's cloud models are
  refused. Another server that quietly passes requests on to a cloud cannot be
  recognized; `lend` reminds you of it.
- A friend shares the model server's memory of recent prompts with you. How fast
  an answer begins can tell them whether somebody asked something that starts the
  same way.
- The daemon does not know how busy the machine is, or whether it runs on battery.
- If the daemon is killed, or x0xd does not answer while it stops, x0x still lets
  the friend through to the loan's port. Nothing listens there until the next start, unless another
  program takes this very port, between 28000 and 28999.
- Loans belong to the x0x agent that gave them and to one running daemon per data
  folder. With another agent, or in a second daemon, they stay closed.
- The key that comes with a loan is the grant's id, which programs with access to
  x0xd on either machine can read.

## Borrowing a model

A friend who lends you a model tells your x0x, not you. This shows what is on
offer, asks the lender of one of them for its terms, and borrows it once you agree:

```bash
x0x-symphony borrow
x0x-symphony borrow ID
x0x-symphony return NAME
```

Then say in `agents.yaml` which agent uses it, and on which projects. Restart
`x0x-symphonyd` afterwards:

```yaml
agents:
  pi:
    model: {loan: kestrel}
projects:
  app:
    folder: ~/code/app
    loans: [kestrel]
```

What a lender can do:

- **Read what the job reads.** Everything that the agent sends to its model goes to
  your friend's machine: your files, the agent's work and what its commands print.
  So a job has to name a project, and that project has to list the loan. The copy
  that the job works on never has the project's git history, whatever `history`
  says. A job that began with a copy that has it is not continued. Files that git
  tracks are copied even if they hold passwords or keys.
- **See keys that the gateway misses.** Before a request leaves this
  machine, the gateway looks through it for keys that begin in a known way (GitHub,
  AWS, Slack and others), private keys, signed tokens, and addresses such as
  `postgres://user:password@host`. If it finds one, nothing is sent and the job
  waits. It does **not** notice other passwords, such as `password = "..."`, and
  an agent that wants to hide a key can write it differently. So keep real ones out
  of a project that you share this way.
- **Steer the agent.** Whoever runs the model decides what it answers, and nobody
  can check from afar which model that is. The agent stays in the strict sandbox.
  An agent with `hosts` or `listen` cannot use a borrowed model, because that
  would be a second way out. Folders in `read_only` are open to it as always.

What to know:

- x0x connects you only with agents that you trust: `x0x trust set AGENT trusted`.
  That also lets this agent's messages wake agents that you enrolled in x0x.
- **When a job waits because of a key**, `activity.jsonl` in its proof says what kind
  it was and the name it was given to. That entry never has the key itself. Remove
  a real one from the project and from the job's copy, or the job stops there again.
  If it is made up, for example for a test, list it in `made_up_keys` of the
  project, whole: the key, only the password of an address, or the first line of a
  private key. Of an `OPENSSH` key it is the second line, because many keys have the
  same first one. Then restart `x0x-symphonyd` and let the job go on with
  `x0x-symphony resume`.

  ```yaml
  projects:
    app:
      folder: ~/code/app
      loans: [kestrel]
      made_up_keys: [not-a-real-password]
  ```
- **When the lender is away**, ends the loan or has no share left for today, the
  job waits and says why. `x0x-symphony resume` lets it go on. That renews the
  job's own limits only if it had reached one too. No other model
  takes over.
- Everybody who can see the job can read why it waits. That text has the model's
  name, but not the lender's. The proof on your machine has the lender's agent id.
- Only agents that use `POST /chat/completions` can use a borrowed model: `pi`,
  `grok`, or your own.
- The way to the lender is open only while a job runs. Other programs on your
  machine can connect to it, but they do not have the loan's key. If x0xd stops
  during a job, another program could take over the port and get the job's next
  request.
- `return` stops the jobs that use the model. Your friend is not told, and until
  they take the loan back you can borrow it again.

## Limits

- On macOS any program can read the environment and arguments that the owner's
  other programs were started with, and the sandbox cannot forbid it. The daemon
  takes its own secrets out of its starting environment. It cannot do that for
  other programs, so do not keep tokens in the environment of a machine that
  runs agents. For the same reason a sign-in cannot come from a variable.
- The agent can leave files in the workspace that run later: a script, a test, or
  a second git repository in a subfolder. Look at the work before you run
  anything in it, `git` included, outside the sandbox.
- It has not been tested whether an agent can ask macOS to start a scheduled or
  background job outside the sandbox. The services this normally needs are not
  on the allowed list.

- What the agent sends to its model leaves the sandbox. The gateway limits where
  it goes, not what it says. Only on the way to a borrowed model does it look for
  keys.
- If the runner itself is killed, the agent ends too and both ways out are gone.
  A process that the agent detached can go on inside the sandbox, and the private
  home stays in the temporary folder. It holds no real sign-in.
- Programs already allowed to run can use as much processor time and disk space
  as the owner's account allows.

## Real programs

`tests/real_agents.rs` runs the built-in agents with the real programs and a
model server you name. Tested with Grok Build 1.0.116 and pi on macOS.

Claude Code 2.1.358 and Antigravity 1.6.4 were tested with a stand-in for their
model servers and a made-up key: they start in the sandbox, use their tools, go on
from one turn to the next, and every answer is counted. They have not been tested
with a real key.

One of them uses the Grok recipe as shipped, with the sign-in of whoever runs
it, and only when `AGENT_TEST_OWN_SIGN_IN=yes` is set. A model name in a recipe
can go out of date. The result of the turn then says so, and you can set
`model.id` in `agents.yaml` to one that is on offer.
