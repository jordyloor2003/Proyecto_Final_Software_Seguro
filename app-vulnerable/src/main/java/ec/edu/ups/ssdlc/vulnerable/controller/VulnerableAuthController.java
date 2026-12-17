package ec.edu.ups.ssdlc.vulnerable.controller;

import com.auth0.jwt.interfaces.DecodedJWT;
import ec.edu.ups.ssdlc.vulnerable.model.UserAccount;
import ec.edu.ups.ssdlc.vulnerable.service.VulnerableAuthService;
import ec.edu.ups.ssdlc.vulnerable.service.VulnerableJwtService;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Controlador REST vulnerable (OWASP A07:2025 - Authentication Failures).
 *
 * Fallas presentes:
 * - Emision de cookies sin banderas HttpOnly ni Secure (CWE-1004 / CWE-614, java:S3330 y java:S2092).
 * - Cierre de sesion sin revocacion en el servidor (adaptado de SessionManagementVulnerability).
 * - Confianza ciega en JWT sin verificacion de firma (CWE-347, java:S5659).
 */
@RestController
@RequestMapping("/api")
public class VulnerableAuthController {

    private final VulnerableAuthService authService;
    private final VulnerableJwtService jwtService;

    public VulnerableAuthController(VulnerableAuthService authService, VulnerableJwtService jwtService) {
        this.authService = authService;
        this.jwtService = jwtService;
    }

    @PostMapping("/auth/login")
    public ResponseEntity<Map<String, Object>> login(
            @RequestBody Map<String, String> credentials,
            HttpServletResponse response) {

        String username = credentials.getOrDefault("username", "");
        String password = credentials.getOrDefault("password", "");

        VulnerableAuthService.AuthOutcome outcome = authService.authenticate(username, password);
        if (!outcome.authenticated()) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED)
                    .body(Map.of("authenticated", false, "error", outcome.message()));
        }

        UserAccount user = outcome.user();
        String token = jwtService.generateUnsignedToken(user.getUsername(), user.getRole());

        // VULNERABLE (java:S3330 y java:S2092): Cookie de sesion sin HttpOnly ni Secure
        Cookie sessionCookie = new Cookie("SESSION_TOKEN", token);
        sessionCookie.setPath("/");
        sessionCookie.setHttpOnly(false);
        sessionCookie.setSecure(false);
        response.addCookie(sessionCookie);

        Map<String, Object> body = new LinkedHashMap<>();
        body.put("authenticated", true);
        body.put("message", outcome.message());
        body.put("username", user.getUsername());
        body.put("role", user.getRole());
        body.put("token", token);
        return ResponseEntity.ok(body);
    }

    @PostMapping("/auth/logout")
    public ResponseEntity<Map<String, Object>> logout(HttpServletResponse response) {
        // VULNERABLE (CWE-613): Solo intenta borrar la cookie en cliente pero NO invalida el token en servidor
        Cookie expired = new Cookie("SESSION_TOKEN", "");
        expired.setPath("/");
        expired.setMaxAge(0);
        expired.setHttpOnly(false);
        expired.setSecure(false);
        response.addCookie(expired);

        return ResponseEntity.ok(Map.of(
                "status", "logged_out",
                "warning", "El token anterior NO fue revocado en el servidor y sigue siendo valido"
        ));
    }

    @GetMapping("/profile")
    public ResponseEntity<Map<String, Object>> getProfile(
            @RequestHeader(value = "Authorization", required = false) String authHeader,
            @CookieValue(value = "SESSION_TOKEN", required = false) String cookieToken) {

        String token = extractToken(authHeader, cookieToken);
        if (token == null) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED)
                    .body(Map.of("error", "Token de autenticacion requerido"));
        }

        DecodedJWT decoded = jwtService.parseWithoutVerification(token);
        String username = decoded.getSubject();
        String role = decoded.getClaim("role").asString();

        UserAccount user = authService.findByUsername(username);
        String email = user != null ? user.getEmail() : username + "@ups-portal.ec";

        Map<String, Object> profile = new LinkedHashMap<>();
        profile.put("username", username);
        profile.put("role", role);
        profile.put("email", email);
        profile.put("mode", "VULNERABLE");
        return ResponseEntity.ok(profile);
    }

    @GetMapping("/admin/audit")
    public ResponseEntity<Map<String, Object>> getAdminAudit(
            @RequestHeader(value = "Authorization", required = false) String authHeader,
            @CookieValue(value = "SESSION_TOKEN", required = false) String cookieToken) {

        String token = extractToken(authHeader, cookieToken);
        if (token == null) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED)
                    .body(Map.of("error", "Token requerido"));
        }

        // VULNERABLE: Confia en el claim "role" de un JWT cuya firma nunca fue validada
        DecodedJWT decoded = jwtService.parseWithoutVerification(token);
        String role = decoded.getClaim("role").asString();

        if (!"ADMIN".equalsIgnoreCase(role)) {
            return ResponseEntity.status(HttpStatus.FORBIDDEN)
                    .body(Map.of("error", "Acceso denegado: requiere rol ADMIN"));
        }

        return ResponseEntity.ok(Map.of(
                "panel", "Panel Confidencial de Auditoria Administrativa",
                "authenticatedAs", decoded.getSubject(),
                "role", role,
                "sensitiveRecords", List.of(
                        "Nomina_2026_Confidencial.csv",
                        "Claves_Respaldo_BD_Prod.enc",
                        "Reporte_Financiero_Q4.pdf"
                )
        ));
    }

    private String extractToken(String authHeader, String cookieToken) {
        if (authHeader != null && authHeader.startsWith("Bearer ")) {
            return authHeader.substring(7);
        }
        return cookieToken;
    }
}
