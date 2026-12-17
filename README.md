# hostheadercheck

Audit web code for the shapes behind Host-header injection: absolute URLs
built from the `Host` header, reset/invite links from `Host`,
`X-Forwarded-Host` trust, host-derived redirects, wildcard
`ALLOWED_HOSTS`, blanket `trust proxy`, `Host` echoed in responses, and
self-declared examples.

## Run

Node 20+, no dependencies:

```sh
node bin/hostheadercheck.js check <file>
node bin/hostheadercheck.js check <file> --json --fail-on-high
node bin/hostheadercheck.js rules
```

## Rules

| id | severity | fires when |
|---|---|---|
| H001 | high | `Host` header read + `http(s)://` or `${` on the line |
| H002 | high | `Host` header read + reset/forgot/verify/invite/confirm on the line |
| H003 | high | `x-forwarded-host` mentioned |
| H004 | medium | `redirect` + `Host` header on the line |
| H005 | medium | `ALLOWED_HOSTS`/`allowedHosts` with `"*"` |
| H006 | medium | `trust proxy ... true` |
| H007 | low | `.send(`/`.json(`/`.write(`/`.end(` with `Host` header |
| H008 | low | file declares itself an example |

`#`/`//`/`/*` comments and `hostheadercheck:ignore` exempt line-scoped rules.

Scoring: 100 minus 10 per high, 5 per medium, 2 per low, floored at 0.

## Example

```sh
$ node bin/hostheadercheck.js check examples/sloppy.js
score=78 high=2 medium=0 low=1 pass=false
```

## Tests

```sh
npm test
```

15 tests cover each rule's firing and non-firing case (allowlisted Host
with a configured origin stays silent, commented lines stay silent),
multi-finding aggregation, scoring and formatting.

## Limits

- Reads text with line-scoped regexes — no server runs, no request is
  sent, no URL is fetched.
- Cannot track data flow across assignments, or what proxy/CDN already
  normalizes the Host header upstream.
- A clean report means no obvious Host-header shape, not "routing is
  safe".

## License

MIT
