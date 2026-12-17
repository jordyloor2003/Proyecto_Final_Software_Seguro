package ec.edu.ups.ssdlc.seguro.service;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Control de tasa (Rate Limiting) y bloqueo temporal contra ataques de fuerza bruta (CWE-307).
 * Alineado con OWASP ASVS V2.2.1 y NIST SP 800-63B seccion 5.2.2.
 */
@Service
public class LoginAttemptService {

    private final int maxFailedAttempts;
    private final long lockoutSeconds;
    private final Map<String, AttemptRecord> attempts = new ConcurrentHashMap<>();

    public LoginAttemptService(
            @Value("${app.security.max-failed-attempts:5}") int maxFailedAttempts,
            @Value("${app.security.lockout-seconds:300}") long lockoutSeconds) {
        this.maxFailedAttempts = maxFailedAttempts;
        this.lockoutSeconds = lockoutSeconds;
    }

    public boolean isBlocked(String key) {
        AttemptRecord attemptRecord = attempts.get(key);
        if (attemptRecord == null) {
            return false;
        }
        if (attemptRecord.lockedUntil() != null && attemptRecord.lockedUntil().isAfter(Instant.now())) {
            return true;
        }
        if (attemptRecord.lockedUntil() != null && attemptRecord.lockedUntil().isBefore(Instant.now())) {
            attempts.remove(key);
        }
        return false;
    }

    public void recordFailure(String key) {
        attempts.compute(key, (k, existing) -> {
            int newCount = (existing == null) ? 1 : existing.failedCount() + 1;
            Instant lockUntil = (newCount >= maxFailedAttempts)
                    ? Instant.now().plusSeconds(lockoutSeconds)
                    : null;
            return new AttemptRecord(newCount, lockUntil);
        });
    }

    public void recordSuccess(String key) {
        attempts.remove(key);
    }

    public int getFailedAttempts(String key) {
        AttemptRecord attemptRecord = attempts.get(key);
        return attemptRecord == null ? 0 : attemptRecord.failedCount();
    }

    private record AttemptRecord(int failedCount, Instant lockedUntil) {
    }
}
