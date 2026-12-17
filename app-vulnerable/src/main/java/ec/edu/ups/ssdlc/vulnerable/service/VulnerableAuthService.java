package ec.edu.ups.ssdlc.vulnerable.service;

import ec.edu.ups.ssdlc.vulnerable.model.UserAccount;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.Map;

/**
 * Servicio de autenticacion vulnerable (OWASP A07:2025 - Authentication Failures).
 * Adaptado de AuthLoginService en OWASP VulnerableApp (SasanLabs).
 *
 * Fallas presentes:
 * 1. Credenciales administrativas hardcodeadas en codigo fuente (CWE-798, java:S2068).
 * 2. Hashing debil de contrasenas con MD5 sin salt (CWE-916 / CWE-328, java:S4790).
 * 3. Registro de contrasenas en texto plano en logs (CWE-532).
 * 4. Enumeracion de usuarios por mensajes de error diferenciados (CWE-204).
 * 5. Ausencia de proteccion contra ataques de fuerza bruta (CWE-307).
 */
@Service
public class VulnerableAuthService {

    private static final Logger LOGGER = LoggerFactory.getLogger(VulnerableAuthService.class);

    // VULNERABLE (CWE-798 / java:S2068): Contrasena hardcodeada en el codigo fuente
    private static final String DEFAULT_ADMIN_PASSWORD = "Admin123!";

    private final Map<String, UserAccount> users = new HashMap<>();

    public VulnerableAuthService() {
        users.put("admin", new UserAccount(
                "admin",
                hashPasswordMd5(DEFAULT_ADMIN_PASSWORD),
                "ADMIN",
                "admin@ups-portal.ec"
        ));
        users.put("maria", new UserAccount(
                "maria",
                hashPasswordMd5("123456"),
                "USER",
                "maria.lopez@ups-portal.ec"
        ));
        users.put("carlos", new UserAccount(
                "carlos",
                hashPasswordMd5("password"),
                "USER",
                "carlos.perez@ups-portal.ec"
        ));
    }

    /**
     * VULNERABLE (CWE-328 / java:S4790): Uso de algoritmo MD5 sin salt para contrasenas.
     */
    public String hashPasswordMd5(String plainPassword) {
        try {
            MessageDigest md = MessageDigest.getInstance("MD5");
            byte[] digest = md.digest(plainPassword.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(digest);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("MD5 no disponible", e);
        }
    }

    /**
     * Autentica al usuario exponiendo:
     * - Logging de contrasena en texto plano (adaptado de VulnerableApp Level 2).
     * - Enumeracion de usuarios (adaptado de VulnerableApp authenticateWithEnumeration).
     * - Sin limite de intentos fallidos (fuerza bruta sin restricciones).
     */
    public AuthOutcome authenticate(String username, String password) {
        // VULNERABLE (CWE-532): Expone la contrasena en los logs de la aplicacion
        LOGGER.info("Intento de login -> usuario: {} | password ingresado: {}", username, password);

        UserAccount user = users.get(username);
        if (user == null) {
            // VULNERABLE (CWE-204): Permite enumerar que usuarios existen en el sistema
            return AuthOutcome.failure("El usuario '" + username + "' no existe en el sistema");
        }

        String providedHash = hashPasswordMd5(password);
        if (!providedHash.equals(user.getPasswordHash())) {
            // VULNERABLE (CWE-204): Confirma que el usuario existe y solo fallo la clave
            return AuthOutcome.failure("Contrasena incorrecta para el usuario '" + username + "'");
        }

        return AuthOutcome.success(user);
    }

    public UserAccount findByUsername(String username) {
        return users.get(username);
    }

    public record AuthOutcome(boolean authenticated, UserAccount user, String message) {
        public static AuthOutcome success(UserAccount user) {
            return new AuthOutcome(true, user, "Autenticacion exitosa");
        }

        public static AuthOutcome failure(String message) {
            return new AuthOutcome(false, null, message);
        }
    }
}
