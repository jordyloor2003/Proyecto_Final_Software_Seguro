package ec.edu.ups.ssdlc.seguro.service;

import ec.edu.ups.ssdlc.seguro.model.UserAccount;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.core.io.ClassPathResource;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.stereotype.Service;

import java.io.IOException;
import java.io.InputStream;
import java.util.Map;
import java.util.Optional;
import java.util.Properties;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Servicio de autenticacion endurecido (OWASP A07:2025).
 *
 * Mitigaciones implementadas:
 * 1. Hashing adaptativo con BCrypt (factor de costo 12) y salt unico (CWE-916).
 * 2. Sin credenciales en texto plano en el codigo fuente (CWE-798).
 * 3. Mensajes de error genericos y comparacion en tiempo constante para evitar enumeracion (CWE-204).
 * 4. Bloqueo temporal / Rate Limiting contra fuerza bruta (CWE-307).
 * 5. Auditoria segura sin exposicion de credenciales ni Log Injection (CWE-532 / CWE-117).
 */
@Service
public class SecureAuthService {

    private static final Logger LOGGER = LoggerFactory.getLogger(SecureAuthService.class);
    private static final String GENERIC_AUTH_ERROR = "Credenciales invalidas";

    private final BCryptPasswordEncoder encoder = new BCryptPasswordEncoder(12);
    private final LoginAttemptService attemptService;
    private final PasswordPolicyValidator policyValidator;
    private final Map<String, UserAccount> users = new ConcurrentHashMap<>();
    private final String dummyHash;

    public SecureAuthService(LoginAttemptService attemptService, PasswordPolicyValidator policyValidator) {
        this.attemptService = attemptService;
        this.policyValidator = policyValidator;
        this.dummyHash = encoder.encode("constant-time-placeholder-value-2026");
        loadBootstrapAccounts();
    }

    private void loadBootstrapAccounts() {
        Properties props = new Properties();
        ClassPathResource resource = new ClassPathResource("bootstrap-accounts.properties");
        if (!resource.exists()) {
            return;
        }
        try (InputStream in = resource.getInputStream()) {
            props.load(in);
            registerPrehashed(props, "admin", "ADMIN", "admin@ups-portal.ec");
            registerPrehashed(props, "maria", "USER", "maria.lopez@ups-portal.ec");
            registerPrehashed(props, "carlos", "USER", "carlos.perez@ups-portal.ec");
        } catch (IOException ex) {
            throw new IllegalStateException("No se pudo cargar el catalogo inicial de cuentas", ex);
        }
    }

    private void registerPrehashed(Properties props, String username, String role, String email) {
        String digest = props.getProperty("account." + username + ".digest");
        if (digest != null && !digest.isBlank()) {
            users.put(username, new UserAccount(username, digest.trim(), role, email));
        }
    }

    public AuthResult authenticate(String username, String providedSecret, String clientIp) {
        String safeUser = sanitizeForLog(username);
        String rateKey = safeUser + "|" + sanitizeForLog(clientIp);

        if (attemptService.isBlocked(rateKey)) {
            LOGGER.warn("Intento bloqueado por exceso de fallos para usuario={}", safeUser);
            return AuthResult.locked("Cuenta bloqueada temporalmente por multiples intentos fallidos. Intente mas tarde.");
        }

        UserAccount account = (username == null) ? null : users.get(username);
        String targetHash = (account != null) ? account.bcryptHash() : dummyHash;
        boolean matches = providedSecret != null && encoder.matches(providedSecret, targetHash);

        if (account == null || !matches) {
            attemptService.recordFailure(rateKey);
            LOGGER.warn("Autenticacion fallida para usuario={}", safeUser);
            return AuthResult.failure(GENERIC_AUTH_ERROR);
        }

        attemptService.recordSuccess(rateKey);
        LOGGER.info("Autenticacion exitosa para usuario={}", safeUser);
        return AuthResult.success(account);
    }

    public Optional<String> registerUser(String username, String candidateSecret, String email) {
        if (username == null || !username.matches("^[a-zA-Z0-9._-]{3,32}$")) {
            return Optional.of("Nombre de usuario invalido (3 a 32 caracteres alfanumericos).");
        }
        if (users.containsKey(username)) {
            return Optional.of("No fue posible completar el registro con los datos proporcionados.");
        }
        Optional<String> policyError = policyValidator.validate(candidateSecret, username);
        if (policyError.isPresent()) {
            return policyError;
        }
        String hash = encoder.encode(candidateSecret);
        users.put(username, new UserAccount(username, hash, "USER", email == null ? username + "@ups-portal.ec" : email));
        LOGGER.info("Nuevo usuario registrado: {}", sanitizeForLog(username));
        return Optional.empty();
    }

    public UserAccount findByUsername(String username) {
        return users.get(username);
    }

    private String sanitizeForLog(String value) {
        if (value == null) {
            return "unknown";
        }
        return value.replaceAll("[\\r\\n\\t]", "_").replaceAll("[^a-zA-Z0-9._:@-]", "");
    }

    public record AuthResult(boolean authenticated, boolean locked, UserAccount user, String message) {
        public static AuthResult success(UserAccount user) {
            return new AuthResult(true, false, user, "Autenticacion exitosa");
        }

        public static AuthResult failure(String message) {
            return new AuthResult(false, false, null, message);
        }

        public static AuthResult locked(String message) {
            return new AuthResult(false, true, null, message);
        }
    }
}
