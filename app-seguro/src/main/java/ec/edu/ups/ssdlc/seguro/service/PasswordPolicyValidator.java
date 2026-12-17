package ec.edu.ups.ssdlc.seguro.service;

import org.springframework.stereotype.Component;

import java.util.Locale;
import java.util.Optional;
import java.util.Set;

/**
 * Validador de politica de credenciales alineado con NIST SP 800-63B y OWASP ASVS V2.1.
 * Exige longitud minima de 12 caracteres y rechaza claves comprometidas frecuentes (CWE-521).
 */
@Component
public class PasswordPolicyValidator {

    private static final int MIN_LENGTH = 12;
    private static final int MAX_LENGTH = 128;

    private static final Set<String> COMMON_WEAK_CREDENTIALS = Set.of(
            "123456",
            "12345678",
            "123456789012",
            "password",
            "password1234",
            "qwerty123456",
            "admin1234567",
            "letmein12345"
    );

    public Optional<String> validate(String candidate, String username) {
        if (candidate == null || candidate.length() < MIN_LENGTH) {
            return Optional.of("La contrasena debe tener al menos " + MIN_LENGTH + " caracteres (NIST SP 800-63B).");
        }
        if (candidate.length() > MAX_LENGTH) {
            return Optional.of("La contrasena excede la longitud maxima permitida (" + MAX_LENGTH + ").");
        }
        String normalized = candidate.toLowerCase(Locale.ROOT);
        if (COMMON_WEAK_CREDENTIALS.contains(normalized)) {
            return Optional.of("La contrasena se encuentra en la lista de claves debiles o filtradas.");
        }
        if (username != null && !username.isBlank() && normalized.contains(username.toLowerCase(Locale.ROOT))) {
            return Optional.of("La contrasena no debe contener el nombre de usuario.");
        }
        return Optional.empty();
    }
}
