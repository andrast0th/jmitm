# jmitm

A small intercepting HTTP(S) proxy in plain Java, similar to mitmproxy or Fiddler. It can chain to an
upstream proxy such as **cntlm**, which handles NTLM authentication to the corporate proxy.

```
browser / curl / JVM / npm  ──►  jmitm :8080  ──►  cntlm :3128  ──►  corporate proxy  ──►  internet
                                 (decrypts and logs TLS)  (NTLM auth)
```

- Java 17+, one dependency (BouncyCastle, used to generate certificates)
- HTTP/1.1, HTTPS interception with per-host certificates generated on the fly (SNI aware), and WebSockets
- Keep-alive, chunked bodies, `Expect: 100-continue`, streaming (large downloads are never held in memory)
- `--ignore` for hosts that must not be intercepted (certificate pinning). Those are tunnelled as-is.
- `--direct` for internal hosts that should bypass the upstream proxy
- Header rewriting from the command line, both for requests and for the upstream proxy itself
  (see [Modifying headers](#modifying-headers))
- Hooks written in Java (`Interceptor`) to change requests and responses, block hosts or mock responses
- A **web UI** at <http://127.0.0.1:8081/> that shows requests live as they come in and as responses arrive
- `--dump DIR` writes each exchange (headers and bodies, gzip decoded) to a readable text file

Not supported: HTTP/2 (both sides are negotiated down to HTTP/1.1 through ALPN) and HTTP/3.

## Build

```bash
./gradlew build          # produces build/libs/jmitm-all.jar
```

On a locked-down network, the Gradle wrapper and Maven Central usually have to go through your
company mirror. Typical options:

- Set `distributionUrl` in `gradle/wrapper/gradle-wrapper.properties` to your Artifactory or Nexus
  copy of `gradle-8.13-bin.zip`, or run with a locally installed Gradle (`gradle build`).
- Replace `mavenCentral()` in `build.gradle.kts` with your internal Maven mirror.
- You can also point Gradle at cntlm: put
  `systemProp.https.proxyHost=127.0.0.1` / `systemProp.https.proxyPort=3128` (and the same for `http.`)
  in `~/.gradle/gradle.properties`.

## Run

```bash
# 1. cntlm listening on 3128 (see below), then:
java -jar build/libs/jmitm-all.jar --listen 8080 --upstream 127.0.0.1:3128 \
     --direct 'localhost,127.*,*.corp.local'
```

The first start creates a CA in `~/.jmitm/` (`jmitm-ca.p12` holds the private key; `jmitm-ca.pem` and
`jmitm-ca.cer` hold the public certificate). You can also download the certificate through the proxy at
<http://jmitm/>.

### Options

```
--listen [host:]port      default 127.0.0.1:8080
--upstream host:port      upstream HTTP proxy (cntlm, px, Squid, ...)
--upstream-auth user:pass Basic auth for the upstream (not needed with cntlm)
--proxy-header [GLOB=]'Name: value'   header for the upstream proxy (CONNECT + plain HTTP)
--set-header [GLOB=]'Name: value'     set/replace a request header (repeatable)
--add-header [GLOB=]'Name: value'     add a request header (repeatable)
--remove-header [GLOB=]Name           remove a request header (repeatable)
--direct HOSTGLOB         bypass the upstream for these hosts (repeatable / comma separated)
--ignore HOSTGLOB         do not decrypt these hosts, just tunnel (repeatable)
--no-intercept            plain forwarding proxy, no decryption
--ca-dir DIR              default ~/.jmitm
--extra-ca FILE.pem       trust an extra CA for outgoing TLS (e.g. the corporate TLS-inspection root)
--os-trust                also trust the Windows / macOS certificate store for outgoing TLS
--insecure                do not verify server certificates
--web [host:]port         web UI address (default 127.0.0.1:8081)
--no-web                  disable the web UI
--web-max-flows N         requests kept in memory for the UI (default 1000)
--dump DIR                write every exchange to DIR
--capture BYTES           body bytes kept per message for the UI and dumps (default 256 KiB)
--quiet / --verbose
```

### Corporate TLS inspection

Many corporate proxies already decrypt TLS and re-sign traffic with their own root CA. When jmitm
connects to servers, it uses the JDK's trust store by default, which does not include that root. You
will see `TLS to server failed: PKIX path building failed`. Fix it with **one** of these:

- `--os-trust` on Windows. The corporate root is normally already in the Windows store.
- `--extra-ca corp-root.pem`. Export the root from your browser's certificate viewer.
- `--insecure`, as a last resort.

## Modifying headers

There are two kinds of header changes. This matters because the upstream proxy cannot see inside HTTPS:

```
client ──► jmitm ──CONNECT example.com:443──► upstream proxy ──► example.com
                   └ --proxy-header goes here    (sees only the CONNECT)
                 ══ TLS tunnel: GET /api ... ═══════════════════════════►
                   └ --set/add/remove-header go here (only example.com sees them)
```

**Request rules** change the HTTP request that the destination server receives (after jmitm has
decrypted it):

```bash
--set-header 'User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64)'   # replace
--add-header 'X-Debug: 1'                                              # append, keep existing
--remove-header 'Cookie'                                               # drop
--set-header 'api.example.com=Authorization: Bearer abc123'            # only for matching hosts
--remove-header '*.tracking.com,ads.*=Referer'                         # globs, comma separated
```

**Proxy headers** are sent to the upstream proxy itself: on the `CONNECT` request for HTTPS, and on
plain-HTTP requests (which the proxy reads in full). Use them when the corporate proxy allows or blocks
traffic based on headers such as `User-Agent`:

```bash
--proxy-header 'User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64)'
--proxy-header '*.internal.corp=X-Forwarded-For: 10.1.2.3'
```

Details:
- Rules run in the order given. `HOSTGLOB=` limits a rule to matching hosts (`*` is a wildcard).
- Request rules run before any Java interceptors, so code can still override them. The web UI shows
  each request's changes as a diff against what the client sent, and the active rules under **Rules**.
  `--dump` files contain the request after the rules were applied.
- Proxy headers are added only on the wire, and are listed in the web UI under "Sent to upstream proxy".
  `--upstream-auth` credentials are always masked there and never written to dumps. With plain HTTP the proxy forwards the same request to the server, so proxy
  headers win over request rules for the same header name.
- `Content-Length`, `Transfer-Encoding`, `Connection`, `Upgrade`, `TE`, `Trailer` and `Keep-Alive`
  cannot be changed, because the proxy needs them for message framing and connection handling.
- To change headers based on more than the host (path, method, other headers), write an
  [interceptor](#writing-interceptors).

## Web UI

Open <http://127.0.0.1:8081/> while jmitm is running. The page is built into the jar, loads nothing
from the internet, and receives updates live (Server-Sent Events).

- Each request appears as soon as it arrives, with a spinner until the response comes back. Status
  codes are colour coded. The Route column shows whether a request went through the upstream proxy
  or directly.
- Click a row to see the request and response headers and bodies. Gzip and deflate bodies are
  decoded, JSON is pretty-printed, form data is listed and images are previewed. Other binary data is
  shown as a hex dump, and every body can be downloaded. There are also **Copy URL** and
  **Copy as cURL** buttons.
- The filter accepts free text, `-exclude`, `status:4xx`, `status:404`, `status:err`, `method:POST`,
  `host:…`, `path:…`, `type:json` and `route:direct`. All terms must match.
- **Rules** (in the top bar) lists the active request header rules, proxy headers, the upstream proxy
  and the `--direct` / `--ignore` hosts.
- Requests whose headers were changed by rules or interceptors get a ✎ marker. Their Request tab
  shows a diff against what the client sent: **+** added, **~** changed (with the old value struck
  through) and **−** removed.
- The Request tab also shows **what the upstream proxy received**. For HTTPS that is the `CONNECT`
  line with its headers (Host, Proxy-Connection, `--proxy-header` values). For plain HTTP it is the
  forwarded request line plus the proxy headers that were added. `--upstream-auth` credentials are
  masked.
- **Tunnels** also lists CONNECTs that were not decrypted (`--ignore`, non-HTTP). Failed client TLS
  handshakes are always listed, because they usually mean a client that doesn't trust the jmitm CA.
- Keys: `/` focuses the filter, `↑`/`↓` (or `j`/`k`) move between requests, `←`/`→` switch between
  Request and Response, `Esc` closes the detail pane.
- **Pause** stops new rows from being added, **Follow** keeps the list scrolled to the newest request,
  and **Clear** empties the list.

Only the first `--capture` bytes of each body are kept, and only the last `--web-max-flows` requests are
kept in memory. The UI shows everything, including cookies and tokens, and has no login. Keep it on
localhost (the default). It only answers requests addressed to localhost, which blocks DNS-rebinding
attacks from websites. If you bind it to another address with `--web`, anyone who can reach that
address can read your traffic.

## Trust the jmitm CA in your clients

| Client | How |
|---|---|
| Windows (Edge/Chrome) | `certutil -user -addstore Root %USERPROFILE%\.jmitm\jmitm-ca.cer` |
| macOS | `security add-trusted-cert -r trustRoot -k ~/Library/Keychains/login.keychain-db ~/.jmitm/jmitm-ca.pem` |
| Firefox | Settings → Certificates → Import, or set `security.enterprise_roots.enabled` |
| curl | `--cacert ~/.jmitm/jmitm-ca.pem`, or `CURL_CA_BUNDLE` |
| Java / Gradle / Maven | `keytool -importcert -alias jmitm -file ~/.jmitm/jmitm-ca.pem -keystore mytrust.p12 -storepass changeit -noprompt`, then `-Djavax.net.ssl.trustStore=mytrust.p12 -Djavax.net.ssl.trustStorePassword=changeit` |
| Node / npm | `NODE_EXTRA_CA_CERTS=~/.jmitm/jmitm-ca.pem` |
| Python requests / pip | `REQUESTS_CA_BUNDLE` / `PIP_CERT` = a bundle that contains the PEM |

Point the clients at the proxy: `HTTP_PROXY=http://127.0.0.1:8080 HTTPS_PROXY=http://127.0.0.1:8080`
(Java: `-Dhttps.proxyHost=127.0.0.1 -Dhttps.proxyPort=8080`, and the same with `http.`).

**Keep `jmitm-ca.p12` private.** Anyone who has it can intercept the traffic of every machine that trusts
your CA. Delete `~/.jmitm` to rotate the CA.

## cntlm setup (`cntlm.ini` / `/etc/cntlm.conf`)

```
Username    jdoe
Domain      CORP
Proxy       corp-proxy.example.com:8080
Listen      127.0.0.1:3128
NoProxy     localhost, 127.0.0.*, 10.*, 192.168.*
```

Generate hashes so the password is not stored in plain text: `cntlm -H -c cntlm.ini`, then paste the
`PassNTLMv2` line into the file. Test it with `cntlm -M http://example.com -c cntlm.ini`.

If cntlm is the weak link (Kerberos-only proxies, password rotation), **px** (`pip install px-proxy`)
can stand in for it. On Windows, px authenticates as the logged-in user without a password.

## Writing interceptors

Implement `jmitm.Interceptor` (`onRequest`, `onResponse`, `onComplete`). Register the class in
`src/main/resources/META-INF/services/jmitm.Interceptor`, then rebuild. See
`src/main/java/jmitm/examples/ExampleInterceptor.java` for adding headers, blocking a host and mocking
an endpoint.

Bodies are streamed and cannot be rewritten in the hooks; heads (method, path, headers, status) can.
`onComplete` receives the first `--capture` bytes of each body.

## License

MIT, see [LICENSE](LICENSE).
