<!-- fleet:header:begin (rendered by `busbar-release plugin heal` from example-private/busbar-release template/ and busbar's plugins.yaml; edit it there) -->
# busbar-auth-header

First-party signed kind:auth plugin cdylib: the header auth, packaged as a droppable busbar plugin. Drop the signed tarball into plugins/.

| kind | alias | crate | busbar | license |
|---|---|---|---|---|
| `auth` | `header` | `busbar-auth-header-plugin` | 1.6.0 (pinned in `.busbar-ref`) | Apache-2.0 |

<!-- fleet:header:end -->

## What it is for

`busbar-auth-header` is an outbound `kind: auth` busbar plugin that presents the operator's own
bound credential or the caller's verified credential (passthrough) in an HTTP header or query
parameter. Each binding keeps its settings and the handle for any configured secret. On each
outbound call, busbar can lend a verified caller credential when the route enables passthrough.
The plugin uses that credential when provided and otherwise reads any configured secret
through busbar's secret custody. The next secret read picks up a rotation.

## Styles

| style | presents |
|---|---|
| `bearer` | `authorization: Bearer <credential>` |
| `api-key` | `<credential>` in a header, `api-key` unless `header` names another |
| `query-key` | `<credential>` as the query parameter `key` unless `param` names another |
| `basic` | Own credential as `authorization: Basic <base64(username:password)>`, using `user` as the username and the bound credential as the password. Caller credential as `authorization: Bearer <credential>`. |

To extract a verified caller's token, the plugin strips one leading `Bearer ` prefix from a lent
`Authorization` value, matching both the header name and prefix case-insensitively, while values
lent from other headers remain opaque.

Nonblank credential bytes are preserved, including leading and trailing space and tab, unless
the selected raw presentation explicitly sets `trim_start`. A credential containing only space
and tab presents no auth field in either credential mode. After any selected raw trim, the
plugin checks the value for ASCII control bytes other than tab, including DEL (`0x7f`). This
check also applies to `query-key` before busbar percent-encodes the parameter name and value,
and to a `basic` password before Base64 encoding. Legal non-ASCII UTF-8 bytes are retained
without normalization. A bearer presentation adds `Bearer ` after the field-value check. The
upstream judges the credential's syntax.

A non-UTF-8 own credential causes a credential refusal during the outbound call. A non-UTF-8
caller credential, or a value that fails the control-byte check in either mode, causes the
plugin to omit the field and log a WARN on that call. The diagnostic names the field
(`header=` or `param=`) and gives the reason without logging the credential. For invalid UTF-8
the reason is `not valid UTF-8`. For a control byte it is `ASCII control character` or, with a
family table, `e.g. a trailing newline`. The upstream determines the response status and may
reject a request that lacks the credential.

## Config

Configured under the `header` module name. The schema describes the instance shape and the
known settings keys across all styles. Both `check` and `open` run the same full configuration
validation, including the selected style's settings keys and values. An unsupported setting is
refused by name (``settings: unknown key `<key>` ``). Credential bytes are read and checked at
request time. For a 1.5.5 settings bag with a `protocol` label, `open` drops the label with one
report line and hands the canonical config back to busbar.

| key | styles | meaning |
|---|---|---|
| `header` | `api-key` | the credential header name, an RFC 9110 token. The plugin lowercases the name and refuses message framing, routing and connection-control fields. |
| `param` | `query-key` | the query parameter name |
| `user` | `basic` | required username, a nonblank string without a colon or an ASCII control character |
| `families` | `bearer`, `api-key` | `[{prefix, header?, trim_start?}]`: the first row whose `prefix` the credential starts with sets the presentation (no `header` = a bearer) |
| `own` | `bearer`, `api-key` | `{header?, trim_start?}` controls how an own credential matching no family is presented (no `header` = a bearer) |
| `passthrough` | `bearer`, `api-key` | `{header?, trim_start?}` controls the same for the caller's credential |
| `trim_start` | in `families`, `own`, `passthrough` | for a raw header, remove leading Unicode whitespace while preserving the remaining bytes |

Family prefix selection ignores leading Unicode whitespace, preserving the existing family rule.
The nested `trim_start` setting takes a boolean and defaults to `false` when omitted. With
`trim_start: false`, the emitted value retains both ASCII and non-ASCII whitespace. If the
selected raw trim removes the whole credential, it presents no field and does not report
invalid bytes. Query parameter names retain their case.

The header name rules also apply to `families[i].header`, `own.header` and `passthrough.header`.
A family prefix must be nonblank and start with a non-whitespace character. Enabling
`trim_start` requires a `header` in the same setting. A `param` must be an RFC 9110 token free
of `&` and `#`. Optional top-level style settings use their defaults when omitted or set to
`null`. A missing or null `user` is refused for `basic`.

To use the `x-goog-api-key` header, select `api-key` and set `header: x-goog-api-key`.

## Diagnostics

| Plugin code | Omitted field |
|---|---|
| `BUSBAR-busbar-auth-header-4030` | A credential header under a binding with a nonempty `families` table, even when no family matches |
| `BUSBAR-busbar-auth-header-4032` | A query parameter or a raw credential header under a binding with no family rows |
| `BUSBAR-busbar-auth-header-4033` | An `authorization` header for a Bearer or Basic presentation under a binding with no family rows |

For an invalid own credential, correct the configured secret at its source. For an invalid
caller credential, the caller should supply a valid UTF-8 credential whose value passes the
byte check.

## Build

```bash
cargo build --release -p busbar-auth-header-plugin
```

## Tests

```bash
cargo test --workspace --locked
```

The workspace runs unit tests, including checks against its own diagnostic catalogue. Behaviour
through the plugin door (describe, open per style, the settings migration) is stated in
`testing/conformance/cases.toml` and run by busbar-release's `busbar-release-plugin-conformance` (binary `busbar-plugin-conformance`) against the
built dynamic library.

## License

Apache-2.0. See [LICENSE](LICENSE).
