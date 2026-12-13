package dev.hive.protocol;

/** Thrown when frame authentication, anti-replay, anti-reflection, or AEAD verification fails. */
public class ProtocolAuthException extends SecurityException {
    public ProtocolAuthException(String message) {
        super(message);
    }

    public ProtocolAuthException(String message, Throwable cause) {
        super(message, cause);
    }
}
