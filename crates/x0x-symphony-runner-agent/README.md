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
| `args`, `env`, `home_files` | May contain `{gateway_url}`, `{gateway_token}`, `{model_url}`, `{model_id}`, `{home}`, `{workspace}` |
| `model` | `url`, `id` and `sign_in` (`none` or `json_file`). A new `url` never keeps the old address's `sign_in`. `also`: other models of the same server that the agent may ask for |
| `job` | What one job may use, see below |
| `allow`, `forward_headers` | Requests and extra headers that the gateway passes on |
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
- **Missing model.** If the model server answers "not found", the gateway asks it
  which models it has. If the turn then fails, the result names the missing model
  and those on offer or, when there is no list, says what to check.
- **Stop.** The ways out close first. Then a helper inside the sandbox kills
  everything the agent started, including detached processes, and the result says
  whether that is confirmed. An agent that attacks the helper is stopped, and
  its stop is reported as not confirmed.

Permission answers are for convenience and for the record. They are not a
security boundary, because an agent may not ask.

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
  it goes, not what it says.
- If the runner itself is killed, the agent ends too and both ways out are gone.
  A process that the agent detached can go on inside the sandbox, and the private
  home stays in the temporary folder. It holds no real sign-in.
- Programs already allowed to run can use as much processor time and disk space
  as the owner's account allows.

## Real programs

`tests/real_agents.rs` runs the built-in agents with the real programs and a
model server you name. Tested with Grok Build 1.0.116 and pi on macOS.

One of them uses the Grok recipe as shipped, with the sign-in of whoever runs
it, and only when `AGENT_TEST_OWN_SIGN_IN=yes` is set. A model name in a recipe
can go out of date. The result of the turn then says so, and you can set
`model.id` in `agents.yaml` to one that is on offer.
