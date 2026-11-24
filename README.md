# cl-mbedtls
CFFI bindings for mbedTLS

## Description
cl-mbedtls provides CFFI bindings for [mbedTLS](https://www.mbed.com/en/technologies/security/mbed-tls/), a secure networking and encryption library. cl-mbedtls is still work in progress. It currently provides enough features to run [PolarSeal](https://github.com/mak08/polarseal). Supports SBCL and CCL.

## Installation
* Configure & build mbedTLS 
  * Download and unpack [mbedTLS](https://www.mbed.com/en/technologies/security/mbed-tls/#Get_mbed_TLS)
  * Enable MBEDTLS_THREADING_PTHREAD and MBEDTLS_THREADING_C in include/mbedtls/config.h
  * Build mbedTLS using
    
    ```
    $ cmake -DUSE_SHARED_MBEDTLS_LIBRARY=On .
    $ make
    $ sudo make install
    ```
 
* Install dependencies
  * [log2](https://github.com/mak08/log2)
  * Via [quicklisp](https://www.quicklisp.org/beta/):
    * bordeaux-threads
    * cl-utilities
  
* Build and load cl-mbedtls
  * Run `make` in the cl-mbedtls folder

    This should generate the ctypes executable, mbed-ctypes.cl and libmbed_aux.so 
  * Load with ASDF:
  
    ```
    (asdf:load-system :cl-mbedtls)
    ```
    
## ToDo
* Fix memory leaks
* Improve installation process
* Add documentation
* Add hashing APIs

## Nonblocking TCP/TLS I/O

The nonblocking API is opt-in. Existing `accept`, `get-line`, `get-octets` and
`write-to-stream` retain their blocking behavior. A connection/listener switched
with `enable-nonblocking` must use the new API; mixing APIs signals an error.
Existing buffered input is preserved when switching an established connection
(for example, after an HTTP WebSocket upgrade).

```lisp
(mbedtls:enable-nonblocking server)
(multiple-value-bind (connection status) (mbedtls:accept-nonblocking server)
  ;; STATUS is :OK or :WANT-READ. No TLS handshake is performed by accept.
  (when connection
    (mbedtls:handshake-nonblocking connection)))
```

| Function | Result |
| --- | --- |
| `accept-nonblocking server` | Connection and `:ok`, or `nil` and `:want-read` |
| `handshake-nonblocking connection` | `:ok`, `:want-read`, or `:want-write` |
| `read-nonblocking connection octets &key start end` | Byte count and `:ok`, `:want-read`, `:want-write`, `:eof`, or `:peer-closed` |
| `write-nonblocking connection &optional octets &key start end` | Byte count and `:ok`, `:want-read`, or `:want-write` |
| `shutdown-nonblocking connection` | `:ok`, `:want-read`, or `:want-write` |
| `wait-for-io connection-or-listener direction &key timeout-ms wakeup` | `:ready`, `:timeout`, or `:wakeup` |
| `input-pending-p connection` | Buffered input/closure or complete TLS record pending |
| `socket-fd connection-or-listener` | Borrowed native descriptor for an external event loop |

Reads and writes accept octet vectors and half-open ranges, with defaults covering
the entire vector. Each call makes at most one native I/O attempt and transfers at
most one library-sized chunk. TLS handshake work may execute multiple CPU steps,
but never waits for the network. Empty ranges return `(values 0 :ok)`.
Fatal transport errors signal `stream-read-error`/`stream-write-error` and leave the
connection in `:failed`; close it rather than retrying. Configuration/programming
errors signal ordinary Lisp errors.

### Ownership and retries

Exactly one thread owns all operations on a connection, including readiness and
cleanup. Producers enqueue application messages under application synchronization
and signal a wakeup; they do not call TLS directly. The API does not implement
message queues, a scheduler, application deadlines, or a concurrent TLS context.

A read can require writability; a write can require readability. Retry the
**original operation** after the requested readiness event. Resume a TLS read that
returned `:want-write` before writing or shutting down. A read returning
`:want-read` permits sending new application data in the meantime.

For writes, the library copies a bounded chunk into owned foreign memory. On a
retry result, call `write-nonblocking` **without an octet vector** until it returns
`:ok`. The foreign pointer, length and bytes remain unchanged across retries,
as required by [mbedTLS's write contract](https://mbed-tls.readthedocs.io/projects/api/en/v3.6.4/api/file/ssl_8h/).
The original Lisp vector need not remain pinned or unchanged. Do not read, submit
another write, or start shutdown while that write is pending. `close-socket` can
always abort it. When a write completes, advance your offset by the returned byte
count and submit the remainder; partial successful writes are normal.

```lisp
(loop with offset = 0 with pending = nil until (= offset (length octets))
      do (multiple-value-bind (count status)
             (if pending
                 (mbedtls:write-nonblocking connection)
                 (mbedtls:write-nonblocking connection octets :start offset))
           (incf offset count)
           (setf pending (member status '(:want-read :want-write)))
           (when pending
             (mbedtls:wait-for-io connection status :timeout-ms 100))))
```

This fragment illustrates retries; production loops also check application
cancellation and deadlines. A successful write means transport acceptance, not
acknowledgment by the remote application.

### Readiness and wakeups

`wait-for-io` accepts a nonnegative timeout in milliseconds (default zero). Socket
readiness is advisory, including EOF/error notifications; retry the operation to
obtain its result. Buffered Lisp input and complete TLS records bypass the socket
wait. A pending TLS record might contain control traffic rather than application
data. Applications using an external poller must also check `input-pending-p`.
Signal interruptions of the built-in poll are retried within the original deadline.

Create a wakeup with `make-io-wakeup`. After queuing work, any producer thread can
call `signal-io-wakeup`; notifications coalesce. The owner supplies it as the
`:wakeup` argument of `wait-for-io`, which consumes notifications and returns
`:wakeup`. On waking, inspect the application queue. Call `close-io-wakeup` only
after all producers and waiters have stopped. An outstanding wakeup takes priority
over socket readiness, including buffered input.

### Closing and scope

`shutdown-nonblocking` sends TLS close-notify or shuts down the TCP write side.
After `:ok`, application writes are forbidden, but reads remain available. Wait
for peer closure under an application deadline, then call `close-socket` and
`deallocate`; `deallocate` also closes nonblocking connections automatically.
`close-socket` is an immediate abort and is idempotent for nonblocking streams;
`deallocate` must be called exactly once. Keep a TLS listener/configuration alive
until all accepted TLS connections have been deallocated.

`:peer-closed` means TLS close-notify; `:eof` means transport EOF without that TLS
notification (or ordinary TCP EOF). Both are sticky read results. Sending application
data after TLS close-notify is rejected. A plain TCP peer
half-close still allows sending a reply. `io-state` reports `:handshaking`, `:open`,
`:closing`, `:write-closed`, `:failed`, or `:closed`.

This implementation targets the library's existing Linux platform and ordinary
TCP/TLS server configuration. It does not add asynchronous DNS/TCP connect, a TLS
client API, DTLS, QUIC, asynchronous private-key engines, or early-data handling.
The existing blocking `connect` can be followed by `enable-nonblocking` for plain
TCP. No PolarCL server behavior changes until PolarCL opts into this interface.

See [examples/nonblocking-echo.cl](examples/nonblocking-echo.cl) for a complete
single-connection TLS echo server with a session deadline. After loading it:

```lisp
(nonblocking-tls-echo "/path/to/test-cert.pem" "/path/to/test-key.pem")
```

### Tests

```lisp
(ql:quickload "cl-mbedtls")
(asdf:test-system "cl-mbedtls")
```

The suite includes existing blocking-write regressions, deterministic TLS retry
and buffer-lifetime checks, socket backpressure, buffered input, cross-thread
wakeups, half-close, and an independent Python TLS echo/close exchange while a
second client stalls its handshake. Integration tests require `openssl`, Python 3,
and permission to bind loopback sockets. They generate disposable certificates
and do not use deployment keys. Run in a separate Lisp image: deterministic tests
temporarily replace native function bindings and must not run alongside servers.
