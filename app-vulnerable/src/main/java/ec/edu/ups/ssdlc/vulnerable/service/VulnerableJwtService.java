package ec.edu.ups.ssdlc.vulnerable.service;

import com.auth0.jwt.JWT;
import com.auth0.jwt.algorithms.Algorithm;
import com.auth0.jwt.interfaces.DecodedJWT;
import org.springframework.stereotype.Service;

import java.util.Date;
import java.util.Random;

/**
 * Servicio JWT vulnerable (OWASP A07:2025 - Authentication Failures).
 * Adaptado del patron vulnerable de JWTVulnerability en OWASP VulnerableApp.
 *
 * Fallas presentes:
 * 1. Algoritmo "none" / falta de verificacion de firma (CWE-347, SonarQube java:S5659).
 * 2. Secreto hardcodeado y debil (CWE-798, SonarQube java:S2068 / S6418).
 * 3. Generacion predecible de identificadores de sesion con java.util.Random (CWE-330, java:S2245).
 * 4. Tokens sin fecha de expiracion ni revocacion (CWE-613).
 */
@Service
public class VulnerableJwtService {

    // VULNERABLE (CWE-798): Secreto criptografico hardcodeado y trivial
    private static final String HARDCODED_JWT_SECRET = "secret123";

    // VULNERABLE (CWE-330 / java:S2245): Generador pseudoaleatorio no criptografico
    private final Random insecureRandom = new Random();

    /**
     * Genera un JWT firmado con algoritmo inseguro 'none' y sin expiracion.
     */
    public String generateUnsignedToken(String username, String role) {
        String sessionId = "SES-" + insecureRandom.nextInt(999999);
        // VULNERABLE (java:S5659): Firma JWT sin algoritmo criptografico (Algorithm.none)
        return JWT.create()
                .withSubject(username)
                .withClaim("role", role)
                .withClaim("sid", sessionId)
                .withIssuedAt(new Date())
                .sign(Algorithm.none());
    }

    /**
     * Genera un JWT con secreto hardcodeado debil.
     */
    public String generateWeakSignedToken(String username, String role) {
        return JWT.create()
                .withSubject(username)
                .withClaim("role", role)
                .withIssuedAt(new Date())
                .sign(Algorithm.HMAC256(HARDCODED_JWT_SECRET));
    }

    /**
     * VULNERABLE (CWE-347 / java:S5659):
     * Decodifica el token JWT SIN verificar la firma criptografica.
     * Cualquier atacante puede alterar el payload (ej. cambiar role a ADMIN) y sera aceptado.
     */
    public DecodedJWT parseWithoutVerification(String token) {
        return JWT.decode(token);
    }
}
