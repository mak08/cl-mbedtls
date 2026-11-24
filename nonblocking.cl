;;; Nonblocking TCP/TLS transport. All connection operations have one owner.
(in-package :mbedtls)

(defcfun "mbedtls_ssl_check_pending" :int (ssl :pointer))
(defcfun ("poll" %io-poll) :int (fds :pointer) (count :unsigned-long) (timeout :int))
(defcfun ("socketpair" %socketpair) :int (domain :int) (type :int) (protocol :int) (fds :pointer))
(defcfun ("__errno_location" %io-errno) :pointer)
(defcfun ("shutdown" %shutdown) :int (fd :int) (how :int))
;; The library currently targets Linux; these are the POSIX pollfd layout/flags.
(defcstruct io-pollfd (fd :int) (events :short) (revents :short))

(defun net-context (thing)
  (etypecase thing
    (ssl-stream (raw-socket thing))
    (plain-stream (socket thing))
    (socket-server (server-socket thing))))

(defun socket-fd (thing)
  "Borrow the native descriptor for an external event loop. Do not close it."
  (mem-ref (net-context thing) :int))

(defun enable-nonblocking (thing)
  "Permanently switch a listener or connected stream to the nonblocking API.
An existing TLS connection retains its completed handshake and buffered input."
  (unless (nonblocking-p thing)
    (check-retval 0 (mbedtls-net-set-nonblock (net-context thing)))
    (when (typep thing 'ssl-stream)
      ;; No timeout callback: mbedTLS must propagate EAGAIN through WANT_READ.
      (mbedtls-ssl-set-bio (socket thing) (raw-socket thing)
                          (foreign-symbol-pointer "mbedtls_net_send")
                          (foreign-symbol-pointer "mbedtls_net_recv")
                          (null-pointer)))
    (setf (nonblocking-p thing) t))
  thing)

(defun require-nonblocking (thing)
  (unless (nonblocking-p thing)
    (error "Call ENABLE-NONBLOCKING before using the nonblocking API.")))

(defun require-io-state (stream states)
  (require-nonblocking stream)
  (unless (member (io-state stream) states)
    (error "Operation invalid in connection state ~s." (io-state stream))))

(defun io-result (stream result operation)
  (cond ((= result MBEDTLS_ERR_SSL_WANT_READ) :want-read)
        ((= result MBEDTLS_ERR_SSL_WANT_WRITE) :want-write)
        ((minusp result)
         (setf (io-state stream) :failed)
         (error (if (member operation '(:write :shutdown))
                    'stream-write-error 'stream-read-error)
                :stream stream :location operation :message (mbedtls-error-text result)))
        (t :ok)))

(defun accept-nonblocking (server)
  "Return (values STREAM :OK), or (values NIL :WANT-READ).
TLS streams are returned before the handshake; drive HANDSHAKE-NONBLOCKING."
  (require-nonblocking server)
  (let ((context (foreign-alloc '(:struct mbedtls_net_context)))
        (stream nil) (env nil) (transferred nil))
    (mbedtls-net-init context)
    (unwind-protect
         (with-foreign-objects ((ip :uint8 16) (ip-size 'size_t) (address :char 46))
           (let ((result (mbedtls_net_accept (server-socket server) context ip 16 ip-size)))
             (when (= result MBEDTLS_ERR_SSL_WANT_READ)
               (return-from accept-nonblocking (values nil :want-read)))
             (unless (zerop result)
               (error 'stream-read-error :location :accept :message (mbedtls-error-text result)))
             (let ((peer (inet-ntop (ecase (mem-ref ip-size 'size_t)
                                     (4 AF_INET) (16 AF_INET6)) ip address 46)))
               (setf stream
                     (if (typep server 'ssl-socket-server)
                         (progn
                           (setf env (create-ssl-env (ssl-config server)))
                           (make-instance 'ssl-stream :socket (ssl-env-ssl env)
                                          :raw-socket context :ssl-env env :peer peer
                                          :keepalive (keepalive server)))
                         (make-instance 'plain-stream :socket context :peer peer
                                        :keepalive (keepalive server))))
               (enable-nonblocking stream)
               (when env (setf (io-state stream) :handshaking))
               (setf transferred t)
               (values stream :ok))))
      (unless transferred
        (mbedtls-net-free context)
        (cond (stream (deallocate stream))
              (t (when env (deallocate env)) (foreign-free context)))))))

(defun handshake-nonblocking (stream)
  "Return :OK, :WANT-READ or :WANT-WRITE. Never wait for socket readiness."
  (require-io-state stream '(:handshaking :open))
  (if (eq (io-state stream) :open) :ok
      (let ((status (io-result stream (mbedtls-ssl-handshake (socket stream)) :handshake)))
        (when (eq status :ok) (setf (io-state stream) :open))
        status)))

(defun input-pending-p (stream)
  "True if Lisp input or a complete TLS record can be processed without polling.
This is a hint, not a promise that the next read returns application data."
  (require-io-state stream '(:open :handshaking :closing :write-closed))
  (or (read-closure stream)
      (< (bufpos stream) (bufsize stream))
      (and (typep stream 'ssl-stream)
           (plusp (mbedtls-ssl-check-pending (socket stream))))))

(defun octet-range (data start end)
  (check-type data (vector (unsigned-byte 8)))
  (check-type start (integer 0))
  (check-type end (integer 0))
  (unless (<= 0 start end (length data)) (error "Invalid octet range.")))

(defun read-nonblocking (stream data &key (start 0) (end (length data)))
  "Fill DATA once; return (values COUNT :OK/:WANT-READ/:WANT-WRITE/:EOF).
TLS close-notify returns :PEER-CLOSED instead of unannounced transport :EOF."
  (require-io-state stream '(:open :write-closed))
  (when (pending-write stream) (error "Resume the pending write before reading."))
  (octet-range data start end)
  (when (= start end) (return-from read-nonblocking (values 0 :ok)))
  (when (< (bufpos stream) (bufsize stream))
    (let ((count (min (- end start) (- (bufsize stream) (bufpos stream)))))
      (replace data (buffer stream) :start1 start :end1 (+ start count)
               :start2 (bufpos stream) :end2 (+ (bufpos stream) count))
      (incf (bufpos stream) count)
      (return-from read-nonblocking (values count :ok))))
  (when (read-closure stream)
    (return-from read-nonblocking (values 0 (read-closure stream))))
  (let* ((pointer (cbuffer-data (buffer% stream)))
         (count (min (- end start) MBEDTLS_SSL_MAX_CONTENT_LEN))
         (result (if (typep stream 'ssl-stream)
                     (mbedtls_ssl_read (socket stream) pointer count)
                     (mbedtls-net-recv (socket stream) pointer count))))
    (setf (read-needs-write-p stream) (= result MBEDTLS_ERR_SSL_WANT_WRITE))
    (cond ((or (zerop result) (= result MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY))
           (setf (read-closure stream) (if (zerop result) :eof :peer-closed))
           (values 0 (read-closure stream)))
          ((plusp result)
           (dotimes (i result) (setf (aref data (+ start i)) (mem-aref pointer :uint8 i)))
           (values result :ok))
          (t (values 0 (io-result stream result :read))))))

(defstruct io-write pointer length)

(defun release-pending-write (stream)
  (when (pending-write stream)
    (foreign-free (io-write-pointer (pending-write stream)))
    (setf (pending-write stream) nil)))

(defun write-nonblocking (stream &optional data &key (start 0) (end (and data (length data))))
  "Attempt one bounded write; return (values COUNT STATUS).
On WANT_READ/WRITE, call again WITHOUT DATA. The owned foreign copy preserves
mbedTLS's pointer, length and bytes across retries. After :OK, advance the caller's
offset by COUNT and submit the remainder. DATA may be changed after submission."
  (require-io-state stream '(:open))
  (when (read-needs-write-p stream) (error "Resume the TLS read before writing."))
  (when (eq (read-closure stream) :peer-closed)
    (error "Cannot send application data after TLS close-notify."))
  (cond ((pending-write stream)
         (when data (error "Resume a pending write without supplying DATA.")))
        (t
         (unless data (error "No pending write to resume."))
         (octet-range data start end)
         (when (= start end) (return-from write-nonblocking (values 0 :ok)))
         (let* ((count (min (- end start) MBEDTLS_SSL_MAX_CONTENT_LEN))
                (pointer (foreign-alloc :uint8 :count count)))
           (dotimes (i count) (setf (mem-aref pointer :uint8 i) (aref data (+ start i))))
           (setf (pending-write stream) (make-io-write :pointer pointer :length count)))))
  (let* ((pending (pending-write stream))
         (result (if (typep stream 'ssl-stream)
                     (mbedtls-ssl-write (socket stream) (io-write-pointer pending) (io-write-length pending))
                     (mbedtls-net-send (socket stream) (io-write-pointer pending) (io-write-length pending)))))
    (if (or (= result MBEDTLS_ERR_SSL_WANT_READ) (= result MBEDTLS_ERR_SSL_WANT_WRITE))
        (values 0 (io-result stream result :write))
        (progn
          (release-pending-write stream)
          (when (zerop result)
            (setf (io-state stream) :failed)
            (error 'stream-write-error :location :write :message "Write made no progress."))
          (values result (io-result stream result :write))))))

(defun shutdown-nonblocking (stream)
  "Send TLS close-notify (or TCP FIN); return :OK/:WANT-READ/:WANT-WRITE.
:OK closes only the write side. Read the peer's closure under an application
deadline, then CLOSE-SOCKET and DEALLOCATE. No application writes after this call."
  (require-io-state stream '(:open :closing :write-closed))
  (when (pending-write stream) (error "Finish the pending write before shutdown."))
  (when (read-needs-write-p stream) (error "Resume the TLS read before shutdown."))
  (when (eq (io-state stream) :write-closed) (return-from shutdown-nonblocking :ok))
  (setf (io-state stream) :closing)
  (let ((result (if (typep stream 'ssl-stream)
                    (mbedtls-ssl-close-notify (socket stream))
                    (%shutdown (socket-fd stream) 1))))
    (let ((status (io-result stream result :shutdown)))
      (when (eq status :ok) (setf (io-state stream) :write-closed))
      status)))

;; Switching APIs is deliberate; the old blocking wrappers would busy-loop on WANT.
(defmethod get-line :before ((stream socket-stream) &key timeout)
  (declare (ignore timeout))
  (when (nonblocking-p stream) (error "Use READ-NONBLOCKING on this stream.")))
(defmethod get-octets :before ((stream socket-stream) length)
  (declare (ignore length))
  (when (nonblocking-p stream) (error "Use READ-NONBLOCKING on this stream.")))
(defmethod write-to-stream :before ((stream socket-stream) data)
  (declare (ignore data))
  ;; ALLOCATE-INSTANCE is used by the existing blocking writer regression tests.
  (when (and (slot-boundp stream 'nonblocking-p) (nonblocking-p stream))
    (error "Use WRITE-NONBLOCKING on this stream.")))
(defmethod accept :before ((server socket-server))
  (when (nonblocking-p server) (error "Use ACCEPT-NONBLOCKING on this listener.")))

(defmethod close-socket :around ((stream socket-stream))
  (if (nonblocking-p stream)
      (unless (eq (io-state stream) :closed)
        ;; Abort is always available, including a pending TLS write or handshake.
        (mbedtls-net-free (net-context stream))
        (release-pending-write stream)
        (setf (io-state stream) :closed))
      (call-next-method)))
(defmethod deallocate :before ((stream socket-stream))
  (when (nonblocking-p stream)
    (close-socket stream)))

(defstruct (io-wakeup (:constructor %make-io-wakeup)) reader writer)

(defun make-io-wakeup ()
  "Create a coalescing wakeup handle. Producers signal; the I/O owner waits.
Close only after all producers and waiters have stopped using the handle."
  (with-foreign-object (fds :int 2)
    (unless (zerop (%socketpair 1 1 0 fds)) (error "Cannot create wakeup socketpair."))
    (let ((reader (foreign-alloc :int :initial-element (mem-aref fds :int 0)))
          (writer (foreign-alloc :int :initial-element (mem-aref fds :int 1))))
      (let ((success nil))
        (unwind-protect
             (progn
               (check-retval 0 (mbedtls-net-set-nonblock reader))
               (check-retval 0 (mbedtls-net-set-nonblock writer))
               (setf success t)
               (%make-io-wakeup :reader reader :writer writer))
          (unless success
            (mbedtls-net-free reader) (mbedtls-net-free writer)
            (foreign-free reader) (foreign-free writer)))))))

(defun signal-io-wakeup (wakeup)
  "Thread-safe notification; the caller must enqueue its work BEFORE signalling."
  (unless (io-wakeup-writer wakeup) (error "Wakeup handle is closed."))
  (with-foreign-object (byte :uint8)
    (setf (mem-ref byte :uint8) 1)
    (let ((result (mbedtls-net-send (io-wakeup-writer wakeup) byte 1)))
      (unless (or (= result 1) (= result MBEDTLS_ERR_SSL_WANT_WRITE))
        (error "Wakeup send failed: ~a" result))))
  t)

(defun close-io-wakeup (wakeup)
  (when (io-wakeup-reader wakeup)
    (mbedtls-net-free (io-wakeup-reader wakeup))
    (mbedtls-net-free (io-wakeup-writer wakeup))
    (foreign-free (io-wakeup-reader wakeup))
    (foreign-free (io-wakeup-writer wakeup))
    (setf (io-wakeup-reader wakeup) nil (io-wakeup-writer wakeup) nil)))

(defun poll-with-deadline (fds count timeout-ms)
  ;; Signal interruption must not extend the caller's deadline or fail the stream.
  (let ((deadline (+ (get-internal-real-time)
                     (ceiling (* timeout-ms internal-time-units-per-second) 1000)))
        (remaining timeout-ms))
    (loop for result = (%io-poll fds count remaining)
          when (not (minusp result)) return result
          do (unless (= 4 (mem-ref (%io-errno) :int)) ; EINTR on Linux
               (error "Readiness poll failed (errno ~d)." (mem-ref (%io-errno) :int)))
             (setf remaining (max 0 (ceiling (* 1000 (- deadline (get-internal-real-time)))
                                            internal-time-units-per-second)))
          when (zerop remaining) return 0)))

(defun wait-for-io (thing direction &key (timeout-ms 0) wakeup)
  "Wait for :WANT-READ or :WANT-WRITE; return :READY, :TIMEOUT or :WAKEUP.
TIMEOUT-MS is nonnegative. Readiness is advisory: retry the original operation.
May also wait on a listener. Native descriptors are exposed for external reactors."
  (require-nonblocking thing)
  (check-type timeout-ms (integer 0 2147483647))
  (let* ((events (ecase direction (:want-read 1) (:want-write 4)))
         (pending (and (eq direction :want-read) (typep thing 'socket-stream)
                       (input-pending-p thing)))
         (count (if wakeup 2 1)))
    (when (and wakeup (null (io-wakeup-reader wakeup))) (error "Wakeup handle is closed."))
    (with-foreign-object (fds '(:struct io-pollfd) count)
      (dotimes (i count)
        (let ((fd (mem-aptr fds '(:struct io-pollfd) i)))
          (setf (foreign-slot-value fd '(:struct io-pollfd) 'fd)
                (if (zerop i) (socket-fd thing) (mem-ref (io-wakeup-reader wakeup) :int))
                (foreign-slot-value fd '(:struct io-pollfd) 'events) (if (zerop i) events 1)
                (foreign-slot-value fd '(:struct io-pollfd) 'revents) 0)))
      (let ((result (poll-with-deadline fds count (if pending 0 timeout-ms))))
        (dotimes (i count)
          (when (logtest 32 (foreign-slot-value (mem-aptr fds '(:struct io-pollfd) i)
                                               '(:struct io-pollfd) 'revents))
            (error "Readiness wait on an invalid descriptor.")))
        (when (and wakeup
                   (not (zerop (foreign-slot-value (mem-aptr fds '(:struct io-pollfd) 1)
                                                  '(:struct io-pollfd) 'revents))))
          ;; Bounded drain; excess notifications simply cause another wakeup.
          (with-foreign-object (bytes :uint8 256)
            (mbedtls-net-recv (io-wakeup-reader wakeup) bytes 256))
          (return-from wait-for-io :wakeup))
        (if (or pending (plusp result)) :ready :timeout)))))
