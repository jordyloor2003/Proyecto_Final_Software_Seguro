package ec.edu.ups.ssdlc.seguro.service;

import com.auth0.jwt.JWT;
import com.auth0.jwt.JWTVerifier;
import com.auth0.jwt.algorithms.Algorithm;
import com.auth0.jwt.exceptions.JWTVerificationException;
import com.auth0.jwt.interfaces.DecodedJWT;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.Base64;
import java.util.Date;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Servicio JWT endurecido contra OWASP A07:2025 (CWE-347, CWE-798, CWE-330, CWE-613).
 *
 * Mitigaciones aplicadas (OWASP ASVS V2/V3 & JWT Cheat Sheet):
 * 1. Algoritmo HMAC-SHA256 explicito y obligatorio (rechaza alg:none y firmas manipuladas).
 * 2. Clave de al menos 256 bits externalizada por variable de entorno o generada con SecureRandom.
 * 3. Expiracion corta obligatoria (15 minutos por defecto).
 * 4. Identificador criptografico unico (jti) generado con SecureRandom.
 * 5. Lista de revocacion en servidor al ejecutar logout.
 */
@Service
public class SecureJwtService {

    private static final int MIN_KEY_BYTES = 32;

    private final Algorithm algorithm;
    private final JWTVerifier verifier;
    private final String issuer;
    private final long expirationSeconds;
    private final SecureRandom secureRandom = new SecureRandom();
    private final Map<String, Instant> revokedTokens = new ConcurrentHashMap<>();

    public SecureJwtService(
            @Value("${app.jwt.secret:}") String configuredSecret,
            @Value("${app.jwt.issuer:ups-auth-portal}") String issuer,
            @Value("${app.jwt.expiration-seconds:900}") long expirationSeconds) {
        this.issuer = issuer;
        this.expirationSeconds = expirationSeconds;
        byte[] keyBytes = resolveSigningKey(configuredSecret);
        this.algorithm = Algorithm.HMAC256(keyBytes);
        this.verifier = JWT.require(this.algorithm)
                .withIssuer(this.issuer)
                .build();
    }

    private byte[] resolveSigningKey(String configuredSecret) {
        if (configuredSecret != null && configuredSecret.getBytes(StandardCharsets.UTF_8).length >= MIN_KEY_BYTES) {
            return configuredSecret.getBytes(StandardCharsets.UTF_8);
        }
        byte[] ephemeralKey = new byte[MIN_KEY_BYTES];
        secureRandom.nextBytes(ephemeralKey);
        return ephemeralKey;
    }

    public String generateToken(String username, String role) {
        Instant now = Instant.now();
        Instant expiresAt = now.plusSeconds(expirationSeconds);
        String jti = generateSecureTokenId();

        return JWT.create()
                .withIssuer(issuer)
                .withSubject(username)
                .withClaim("role", role)
                .withJWTId(jti)
                .withIssuedAt(Date.from(now))
                .withExpiresAt(Date.from(expiresAt))
                .sign(algorithm);
    }

    public DecodedJWT verifyToken(String token) {
        DecodedJWT decoded = verifier.verify(token);
        String jti = decoded.getId();
        if (jti == null || isRevoked(jti)) {
            throw new JWTVerificationException("El token ha sido revocado o carece de identificador valido");
        }
        return decoded;
    }

    public void revokeToken(String token) {
        try {
            DecodedJWT decoded = verifier.verify(token);
            String jti = decoded.getId();
            Instant exp = decoded.getExpiresAtAsInstant();
            if (jti != null && exp != null) {
                revokedTokens.put(jti, exp);
            }
            cleanupExpiredRevocations();
        } catch (JWTVerificationException ignored) {
            // Si el token ya es invalido o expiro, no requiere revocacion adicional
        }
    }

    public long getExpirationSeconds() {
        return expirationSeconds;
    }

    private boolean isRevoked(String jti) {
        Instant expiry = revokedTokens.get(jti);
        if (expiry == null) {
            return false;
        }
        if (expiry.isBefore(Instant.now())) {
            revokedTokens.remove(jti);
            return false;
        }
        return true;
    }

    private void cleanupExpiredRevocations() {
        Instant now = Instant.now();
        revokedTokens.entrySet().removeIf(entry -> entry.getValue().isBefore(now));
    }

    private String generateSecureTokenId() {
        byte[] randomBytes = new byte[24];
        secureRandom.nextBytes(randomBytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(randomBytes);
    }
}
