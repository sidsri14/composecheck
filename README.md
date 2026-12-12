# composecheck

Audit Docker Compose files for the risky defaults that reach production:
privileged containers, database ports published to the host, plaintext
passwords in `environment`, `latest`/missing image tags, services with no
restart policy, the Docker socket mounted into app containers, and content
mounts left read-write.

## Run

Node 20+, no dependencies:

```sh
node bin/composecheck.js check <compose.yaml>
node bin/composecheck.js check <file> --json --fail-on-high
node bin/composecheck.js rules
```

## Rules

| id | severity | fires when |
|---|---|---|
| C001 | high | `privileged: true` |
| C002 | high | DB port (5432/3306/6379/27017/9200/5601) published under `ports:` |
| C003 | high | `*_PASSWORD=` literal (no `${VAR}` indirection) |
| C004 | medium | image tag `latest` or missing |
| C005 | medium | image/build service with no `restart:` |
| C006 | medium | `/var/run/docker.sock` mounted |
| C007 | low | content/config mount without `:ro` |
| C008 | low | file declares itself an example |

A `#` comment or `composecheck:ignore` / `intentional` marker exempts
line-scoped rules.

Scoring: 100 minus 10 per high, 5 per medium, 2 per low, floored at 0.

## Example

```sh
$ node bin/composecheck.js check examples/sloppy.yaml
score=51 high=3 medium=3 low=2 pass=false
HIGH   C001 line 4 — privileged
HIGH   C002 line 6 — 5432 published
HIGH   C003 line 8 — plaintext password
MEDIUM C004 line 3 — latest
MEDIUM C005 web — no restart policy
MEDIUM C006 line 11 — docker.sock
LOW    C007 line 10 — writable mount
LOW    C008 self-declared example
```

## Tests

```sh
npm test
```

14 tests cover each rule's firing and non-firing case (indirected secrets
stay silent, internal-only DB ports stay silent, `:ro` mounts stay silent),
multi-finding aggregation, scoring and formatting. All passed first run.

## Limits

- Reads text with line-scoped regexes — no YAML parse, no `compose config`,
  no daemon. Heuristics (two-space service blocks, ports-block backscan)
  read conservatively on unusual indentation.
- Cannot see firewall rules, secrets managers, or registry policy
  compensating upstream.
- A clean report means no obvious risky default, not "stack is safe".

## License

MIT
