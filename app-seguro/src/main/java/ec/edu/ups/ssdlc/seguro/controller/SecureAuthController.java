package ec.edu.ups.ssdlc.seguro.controller;

import com.auth0.jwt.exceptions.JWTVerificationException;
import com.auth0.jwt.interfaces.DecodedJWT;
import ec.edu.ups.ssdlc.seguro.model.UserAccount;
import ec.edu.ups.ssdlc.seguro.service.SecureAuthService;
import ec.edu.ups.ssdlc.seguro.service.SecureJwtService;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseCookie;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * Controlador REST seguro contra OWASP A07:2025 - Authentication Failures.
 *
 * Mitigaciones aplicadas:
 * - Cookies con HttpOnly=true, Secure=true, SameSite=Strict y Max-Age limitado (CWE-1004 / CWE-614).
 * - Revocacion real de sesiones/tokens en el servidor durante logout (CWE-613).
 * - Verificacion criptografica obligatoria de JWT (HS256, firma, emisor, expiracion y revocacion).
 * - Respuesta HTTP 429 Too Many Requests ante intentos de fuerza bruta (CWE-307).
 */
@RestController
@RequestMapping("/api")
public class SecureAuthController {

    private static final String SESSION_COOKIE = "SESSION_TOKEN";
    private static final String ERROR_KEY = "error";

    private final SecureAuthService authService;
    private final SecureJwtService jwtService;

    public SecureAuthController(SecureAuthService authService, SecureJwtService jwtService) {
        this.authService = authService;
        this.jwtService = jwtService;
    }

    @PostMapping("/auth/register")
    public ResponseEntity<Map<String, Object>> register(@RequestBody Map<String, String> payload) {
        String username = payload.get("username");
        String credential = payload.get("password");
        String email = payload.get("email");

        Optional<String> error = authService.registerUser(username, credential, email);
        if (error.isPresent()) {
            return ResponseEntity.badRequest().body(Map.of("registered", false, ERROR_KEY, error.get()));
        }
        return ResponseEntity.status(HttpStatus.CREATED)
                .body(Map.of("registered", true, "username", username));
    }

    @PostMapping("/auth/login")
    public ResponseEntity<Map<String, Object>> login(
            @RequestBody Map<String, String> credentials,
            HttpServletRequest request) {

        String username = credentials.getOrDefault("username", "");
        String credential = credentials.getOrDefault("password", "");
        String clientIp = request.getRemoteAddr();

        SecureAuthService.AuthResult result = authService.authenticate(username, credential, clientIp);
        if (result.locked()) {
            return ResponseEntity.status(HttpStatus.TOO_MANY_REQUESTS)
                    .body(Map.of("authenticated", false, ERROR_KEY, result.message()));
        }
        if (!result.authenticated()) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED)
                    .body(Map.of("authenticated", false, ERROR_KEY, result.message()));
        }

        UserAccount user = result.user();
        String token = jwtService.generateToken(user.username(), user.role());

        ResponseCookie cookie = ResponseCookie.from(SESSION_COOKIE, token)
                .httpOnly(true)
                .secure(true)
                .sameSite("Strict")
                .path("/")
                .maxAge(Duration.ofSeconds(jwtService.getExpirationSeconds()))
                .build();

        Map<String, Object> body = new LinkedHashMap<>();
        body.put("authenticated", true);
        body.put("message", result.message());
        body.put("username", user.username());
        body.put("role", user.role());
        body.put("token", token);
        body.put("expiresInSeconds", jwtService.getExpirationSeconds());

        return ResponseEntity.ok()
                .header(HttpHeaders.SET_COOKIE, cookie.toString())
                .body(body);
    }

    @PostMapping("/auth/logout")
    public ResponseEntity<Map<String, Object>> logout(
            @RequestHeader(value = HttpHeaders.AUTHORIZATION, required = false) String authHeader,
            @CookieValue(value = SESSION_COOKIE, required = false) String cookieToken) {

        String token = extractToken(authHeader, cookieToken);
        if (token != null) {
            jwtService.revokeToken(token);
        }

        ResponseCookie clearCookie = ResponseCookie.from(SESSION_COOKIE, "")
                .httpOnly(true)
                .secure(true)
                .sameSite("Strict")
                .path("/")
                .maxAge(Duration.ZERO)
                .build();

        return ResponseEntity.ok()
                .header(HttpHeaders.SET_COOKIE, clearCookie.toString())
                .body(Map.of("status", "logged_out", "revoked", true));
    }

    @GetMapping("/profile")
    public ResponseEntity<Map<String, Object>> getProfile(
            @RequestHeader(value = HttpHeaders.AUTHORIZATION, required = false) String authHeader,
            @CookieValue(value = SESSION_COOKIE, required = false) String cookieToken) {

        String token = extractToken(authHeader, cookieToken);
        if (token == null) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED)
                    .body(Map.of(ERROR_KEY, "Token de autenticacion requerido"));
        }

        try {
            DecodedJWT verified = jwtService.verifyToken(token);
            String username = verified.getSubject();
            UserAccount user = authService.findByUsername(username);
            if (user == null) {
                return ResponseEntity.status(HttpStatus.UNAUTHORIZED)
                        .body(Map.of(ERROR_KEY, "Sesion invalida"));
            }

            Map<String, Object> profile = new LinkedHashMap<>();
            profile.put("username", user.username());
            profile.put("role", user.role());
            profile.put("email", user.email());
            profile.put("mode", "SEGURO");
            return ResponseEntity.ok(profile);
        } catch (JWTVerificationException ex) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED)
                    .body(Map.of(ERROR_KEY, "Token invalido, expirado o revocado"));
        }
    }

    @GetMapping("/admin/audit")
    public ResponseEntity<Map<String, Object>> getAdminAudit(
            @RequestHeader(value = HttpHeaders.AUTHORIZATION, required = false) String authHeader,
            @CookieValue(value = SESSION_COOKIE, required = false) String cookieToken) {

        String token = extractToken(authHeader, cookieToken);
        if (token == null) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED)
                    .body(Map.of(ERROR_KEY, "Token de autenticacion requerido"));
        }

        try {
            DecodedJWT verified = jwtService.verifyToken(token);
            UserAccount user = authService.findByUsername(verified.getSubject());
            if (user == null || !"ADMIN".equalsIgnoreCase(user.role())) {
                return ResponseEntity.status(HttpStatus.FORBIDDEN)
                        .body(Map.of(ERROR_KEY, "Acceso denegado: privilegios insuficientes"));
            }

            return ResponseEntity.ok(Map.of(
                    "panel", "Panel Confidencial de Auditoria Administrativa",
                    "authenticatedAs", user.username(),
                    "role", user.role(),
                    "sensitiveRecords", List.of(
                            "Nomina_2026_Confidencial.csv",
                            "Claves_Respaldo_BD_Prod.enc",
                            "Reporte_Financiero_Q4.pdf"
                    )
            ));
        } catch (JWTVerificationException ex) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED)
                    .body(Map.of(ERROR_KEY, "Token invalido, expirado o revocado"));
        }
    }

    private String extractToken(String authHeader, String cookieToken) {
        if (authHeader != null && authHeader.startsWith("Bearer ")) {
            return authHeader.substring(7);
        }
        return cookieToken;
    }
}
