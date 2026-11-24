;;; Load cl-mbedtls first, then this file. Serve one TLS echo connection.
;;; The caller supplies test/development certificate and key paths.
(in-package :cl-user)

(defun nonblocking-tls-echo (certificate key &key (port "8443") (timeout-seconds 30))
  (let ((server (mbedtls:enable-nonblocking
                 (mbedtls:create-ssl-socket-server "127.0.0.1" port
                                                  :server-cert certificate :server-key key)))
        (connection nil)
        (deadline (+ (get-internal-real-time)
                     (* timeout-seconds internal-time-units-per-second))))
    (labels ((await (thing status)
               (when (>= (get-internal-real-time) deadline) (error "Echo session deadline exceeded."))
               (when (member status '(:want-read :want-write))
                 (mbedtls:wait-for-io thing status :timeout-ms 100)))
             (send-message (bytes count)
               (loop with offset = 0 with pending = nil until (= offset count)
                     do (multiple-value-bind (written status)
                            (if pending (mbedtls:write-nonblocking connection)
                                (mbedtls:write-nonblocking connection bytes :start offset :end count))
                          (incf offset written)
                          (setf pending (member status '(:want-read :want-write)))
                          (await connection status)))))
      (unwind-protect
           (progn
             (loop (multiple-value-bind (accepted status) (mbedtls:accept-nonblocking server)
                     (when accepted (setf connection accepted) (return))
                     (await server status)))
             (loop for status = (mbedtls:handshake-nonblocking connection)
                   until (eq status :ok) do (await connection status))
             (let ((bytes (make-array 4096 :element-type '(unsigned-byte 8))))
               (loop (multiple-value-bind (count status) (mbedtls:read-nonblocking connection bytes)
                       (case status
                         (:ok (send-message bytes count))
                         (:peer-closed (return))
                         (:eof (return-from nonblocking-tls-echo :abrupt-eof))
                         (otherwise (await connection status))))))
             (loop for status = (mbedtls:shutdown-nonblocking connection)
                   until (eq status :ok) do (await connection status))
             :closed)
        (when connection (mbedtls:deallocate connection))
        (mbedtls:deallocate server)))))
