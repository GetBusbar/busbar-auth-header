# busbar-auth-header

[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Busbar](https://img.shields.io/badge/busbar-1.6.0-0A66C2)](https://getbusbar.com)
[![Plugin kind](https://img.shields.io/badge/kind-auth-2ea043)](https://github.com/GetBusbar/busbar/blob/main/docs/plugins.md)

An outbound-only `kind: auth` plugin (config alias `header`) that presents a credential to an
upstream in an HTTP header or query parameter, using the `bearer`, `api-key`, `query-key` or
`basic` style. It presents either the operator's own bound credential or the caller's verified
credential (passthrough). It is **linked into the default Busbar 1.6.0 distribution** and can also
be packaged as a droppable signed plugin tarball for core-only builds.

| kind | alias | crates | busbar | license |
|---|---|---|---|---|
| `auth` | `header` | `busbar-auth-header` (logic, rlib), `busbar-auth-header-plugin` (cdylib) | 1.6.0 | Apache-2.0 |

## Installation & enabling (Busbar 1.6.0)

**Default build.** The plugin is linked into the default `busbar` 1.6.0 binary. Nothing needs to
be installed, and no `plugins.enabled: true` is required: outbound bindings with these four styles
work out of the box.

**Core-only / minimal builds.** The `busbar-auth-header-plugin` crate builds the same plugin as a
`cdylib` that exports one symbol, `busbar_plugin`. Drop the signed `.tar.gz` into `plugins.dir`:

```yaml
plugins:
  enabled: true
  dir: plugins
```

Busbar accepts a first-party tarball only when it carries a release seal; its embedded root keys
verify the signing-key documents in that seal, not the artifact directly, so a tarball signed
directly by a root key is refused. Check the result with `busbar --list-plugins` and `busbar --validate`.
`--validate` opens no Store, so before it runs a dropped-in plugin's native settings checker the
operator's base `config.yaml` must also pin the archive: a `plugins.fetch` entry whose `filename`
matches the tarball and whose `sha256` is the SHA-256 of the complete signed `.tar.gz` (not the
library digest in its manifest). Without a matching pin, `--validate` refuses the plugin; a valid
signature does not replace the pin.

## How it works

Each instance is one outbound binding. It keeps its style, its settings and the **handle** of its
credential secret, never the credential itself. On each outbound call:

1. If busbar lends a verified caller credential (the route enables passthrough), the plugin
   presents that credential.
2. Otherwise it reads the binding's own credential through busbar's secret custody on that call,
   so a rotated secret takes effect on the next request. A binding with no `credential` and no
   lent caller credential presents nothing.

Every style is declared per-request (`Style::PER_REQUEST`), and the answer states a cache time of
`0`. The plugin names no endpoint and opens no network connection.

### Styles

| style | presents |
|---|---|
| `bearer` | `authorization: Bearer <credential>` |
| `api-key` | `<credential>` in a header: `api-key` unless `header` names another |
| `query-key` | `<credential>` as the query parameter `key` unless `param` names another |
| `basic` | Own credential: `authorization: Basic <base64(user:password)>` (RFC 7617), with `user` as the username and the bound credential as the password. Caller credential: `authorization: Bearer <credential>`. |

To use the `x-goog-api-key` header, select `api-key` and set `header: x-goog-api-key`.

### Caller credentials

The plugin uses the first caller credential busbar lends. When it was lent from an
`Authorization` header, one leading `Bearer ` prefix is stripped; both the header name and the
prefix match case-insensitively. A value lent from any other header is used as is. When the
selected presentation is a bearer and the caller's header already used the exact spelling
`Bearer `, the original value is forwarded without re-staging.

### Credential bytes

- Nonblank credential bytes are preserved, including interior space and tab. Because RFC 9113
  §8.2.1 forbids HTTP/2 field values from starting or ending with ASCII space or tab, raw header
  presentations refuse leading or trailing space or tab (unless `trim_start` removes leading
  whitespace), and bearer presentations refuse trailing space or tab. `query-key` values and
  `basic` own passwords are encoded rather than sent as raw header values, so they are not subject
  to the edge-whitespace restriction.
- A credential that is empty or contains only space and tab presents no field, in either mode.
  The same holds when a selected `trim_start` removes the whole credential.
- After any selected trim, the value must be a legal HTTP field value: no ASCII control byte
  other than tab, and no DEL (`0x7f`). This check also applies to `query-key` values (busbar
  percent-encodes the parameter name and value) and to a `basic` password before Base64 encoding.
- A `basic` own password may not contain any ASCII control byte, **including tab** (RFC 7617).
- Legal non-ASCII UTF-8 bytes are kept without normalization. The upstream judges the
  credential's syntax.

### Fail-closed refusals

A credential that is present but cannot be presented fails the outbound call; the plugin never
forwards the request without it. A credential that is empty, blank (only space and tab), or
trimmed to nothing by `trim_start` is not refused: the call proceeds with no auth field and no
diagnostic (see [Credential bytes](#credential-bytes)), as does a binding with no `credential`
and no lent caller credential.

| credential | condition | result |
|---|---|---|
| own | not valid UTF-8 | refused `R_CONFIG` (`credential: the credential is not UTF-8`), and a WARN diagnostic is logged |
| own | fails the byte check | refused `R_CONFIG`, and a WARN diagnostic is logged |
| caller | not valid UTF-8 | refused `R_BAD_CREDENTIAL`, and a WARN diagnostic is logged |
| caller | fails the byte check | refused `R_BAD_CREDENTIAL`, and a WARN diagnostic is logged |

The diagnostic names the field (`header=<name>` or `param=<name>`) and the reason, and never
contains credential bytes. The reason is `ASCII control character` for a bad byte (`e.g. a
trailing newline` under a binding with a family table) and `not valid UTF-8` for invalid UTF-8.

## Configuration (1.6.0 YAML)

An outbound binding has the shape `{style, credential?, settings?}`; unknown top-level keys are
refused, as is an explicit `null` `credential` or `settings` (omit the key instead). `credential` is a Busbar secret reference (core hands the plugin `{"$secret": n}`, with
`n` in `1..=65535`). Omit it for a binding that only forwards the caller's credential. For example,
an `api-key` binding whose key comes from an environment variable through the linked `env`
secret source:

```yaml
style: api-key
credential: { env: UPSTREAM_API_KEY }
settings:
  header: x-api-key
```

A `bearer` binding that presents some credential families in other headers:

```yaml
style: bearer
credential: { env: UPSTREAM_TOKEN }
settings:
  families:
    - { prefix: "sk-ant-", header: x-api-key }
    - { prefix: "AIza", header: x-goog-api-key, trim_start: true }
```

See busbar's
[configuration reference](https://github.com/GetBusbar/busbar/blob/main/docs/configuration.md)
for where outbound auth bindings attach to providers and upstreams.

### Settings

`settings` is a closed object. Each style reads only its own keys; any other key is refused by
name (``settings: unknown key `<key>` ``). An optional top-level setting that is omitted or `null` takes its
default, as does an omitted or `null` `header` inside `families` rows, `own` and `passthrough`.
A nested `trim_start` may be omitted (default `false`), but an explicit `null` is refused.

| key | styles | type | default | meaning and constraints |
|---|---|---|---|---|
| `header` | `api-key` | string | `api-key` | The credential header name. Must be nonblank and an RFC 9110 token. It is lowercased. `host`, `content-length`, `transfer-encoding`, `connection`, `keep-alive`, `te`, `trailer`, `upgrade` and `proxy-connection` are refused. |
| `param` | `query-key` | string | `key` | The query parameter name. Must be nonblank, an RFC 9110 token, and free of `&` and `#`. Its case is kept. |
| `user` | `basic` | string | **required** | The username. Must be nonblank and must not contain `:` or an ASCII control character. A missing or `null` `user` is refused. |
| `families` | `bearer`, `api-key` | list of `{prefix, header?, trim_start?}` | `[]` | The first row whose `prefix` the credential starts with sets the presentation; a row with no `header` presents a bearer. Prefix matching ignores the credential's leading Unicode whitespace. `prefix` must be nonblank and must not start with whitespace. When two rows share a prefix, the first wins. |
| `own` | `bearer`, `api-key` | `{header?, trim_start?}` | the style's default | How an own credential that matches no family is presented; no `header` = a bearer. |
| `passthrough` | `bearer`, `api-key` | `{header?, trim_start?}` | see below | How a caller credential that matches no family is presented; no `header` = a bearer. |
| `trim_start` | inside `families` rows, `own`, `passthrough` | boolean | `false` | For a raw header, remove leading Unicode whitespace and keep the remaining bytes. Setting `trim_start: true` requires a `header` in the same object (`trim_start: false` is accepted without one). |

The `header` rules also apply to `families[i].header`, `own.header` and `passthrough.header`.
The style's default presentation is `authorization: Bearer` for `bearer` and the `header` setting
(default `api-key`) for `api-key`. When `own` is set and `passthrough` is not, caller credentials
use the style's default presentation. When `own` is not set, caller credentials use
`passthrough` if given, else the style's default.

### Validation

`check` (`busbar --validate`) and `open` run the same validation, covering the instance shape,
the style, every settings key and every value. A settings value refusal names the setting (for
example ``outbound auth setting `families[0].prefix` must not be blank``) and does not echo the
value. Malformed JSON and most config-shape type errors get a generic message that names no
field (`config: it is not well-formed JSON …`, `config: a field is missing or has the wrong type
…`); the decoder's input text is withheld. Some refusals do echo the offending input: an
unsupported style (``outbound auth style `<style>` is not served by this plugin``), an unknown
settings key (by name), unknown top-level or nested object keys (for example
``config: unknown field `extra` `` in the binding object, `credential`, `own`, `passthrough`, or a
`families` row), and an out-of-range secret handle
(`config: credential.$secret <n> is out of range (expected 1..=65535)`). Credential bytes are read and checked only
at request time.

### Upgrading from 1.5

The plugin also answers to its 1.5 module names `header` and `auth-header`. A 1.5 settings bag
that carries a `protocol` label is accepted: `open` drops the key, logs one INFO line
(`settings.protocol: not a setting of any header style; dropped`) and hands the canonical config
back to busbar. See the [1.6 migration guide](https://getbusbar.com/docs/migration-1-6/).

## Diagnostics

The plugin declares three error numbers; each is a row in
[`docs/diagnostics.json`](docs/diagnostics.json). All are logged at WARN on the failing outbound
call.

| code | raised for |
|---|---|
| `BUSBAR-busbar-auth-header-4030` | A credential header under a binding with a nonempty `families` table, even when no family matches |
| `BUSBAR-busbar-auth-header-4032` | A query parameter, or a raw credential header under a binding with no family rows |
| `BUSBAR-busbar-auth-header-4033` | An `authorization` header for a Bearer or Basic presentation under a binding with no family rows |

For an own credential, correct the configured secret at its source. For a caller credential, the
caller must send valid UTF-8 without disallowed control bytes.

## Security

- **Fail closed.** A credential that is present but cannot be presented (not valid UTF-8, or
  containing a disallowed byte in the value that would be sent) refuses the call instead of
  sending the request unauthenticated (see [Fail-closed refusals](#fail-closed-refusals)). An
  empty or blank credential is treated as no credential, and the request is sent with no auth
  field. Blankness is judged after any trimming the selected presentation applies: with
  `trim_start`, a credential made only of leading whitespace (for example a single newline) is
  trimmed to nothing and sent as no credential rather than refused.
- **No secret held.** The instance stores only the secret handle. The own credential is read
  through busbar's custody on every call.
- **Wiped staging.** A `Bearer` or `Basic` value the plugin builds is assembled in a stack buffer
  (512 bytes or 4 KiB) or, when larger, in an exact-size secure heap buffer. The bytes are wiped
  when the buffer is dropped. The Basic `user:password` pair is Base64-encoded as it is read and
  never copied into a buffer of its own. A caller value arriving on `Authorization` with the exact
  `Bearer ` prefix is not staged when presented as Bearer: it is forwarded directly from the
  borrowed input.
- **No credential in logs.** Diagnostics and settings refusals never contain credential bytes.
  Settings value refusals name the setting, not its value. The exceptions listed under
  [Validation](#validation) echo a style name, key name or secret handle number, never a secret.
- **No `unsafe`.** Both crates are `#![forbid(unsafe_code)]`.
- **No egress of its own.** The plugin declares no endpoint; busbar owns the connection to the
  upstream.

Verify signed plugin tarballs as described in busbar's
[plugin documentation](https://github.com/GetBusbar/busbar/blob/main/docs/plugins.md). Report
vulnerabilities as described in [SECURITY.md](SECURITY.md).

## Build & test

The workspace has two crates: `auth-header` (the logic, linked by busbar builds) and
`auth-header-plugin` (the droppable `cdylib`). Rust 1.98 or later.

```bash
cargo build --release --locked -p busbar-auth-header-plugin
cargo test --workspace --locked
```

The unit tests cover each style in both credential modes, the settings validation, the embedded
settings schema and the diagnostic catalogue. `auth-header-plugin/tests/wire_golden.rs` admits the
statically linked `busbar_auth_header::PLUGIN`, drives it through its real entry points and
compares against
`auth-header-plugin/tests/wire_golden.txt`. Plugin-level behavior (open for each style, the
generic auth suite for each style, and the `protocol` migration) is stated in
[`testing/conformance/cases.toml`](testing/conformance/cases.toml) and run by busbar's plugin
conformance harness against the built dynamic library.

## Contributing & license

See [CONTRIBUTING.md](CONTRIBUTING.md) and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md). Licensed under Apache-2.0; see [LICENSE](LICENSE) and
[NOTICE](NOTICE).
