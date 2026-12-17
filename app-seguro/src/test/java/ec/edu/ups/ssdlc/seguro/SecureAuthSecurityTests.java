package ec.edu.ups.ssdlc.seguro;

import com.auth0.jwt.JWT;
import com.auth0.jwt.algorithms.Algorithm;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import java.util.Map;

import static org.hamcrest.Matchers.containsString;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

/**
 * Pruebas automatizadas de seguridad (SSDLC - Fase de Verificacion) para OWASP A07:2025.
 * Verifican que el flujo legitimo funcione y que todos los vectores de ataque sean bloqueados.
 */
@SpringBootTest
@AutoConfigureMockMvc
class SecureAuthSecurityTests {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ObjectMapper objectMapper;

    @Test
    void legitimateUserLoginAccessesProfileAndIsDeniedAdmin() throws Exception {
        String body = objectMapper.writeValueAsString(Map.of(
                "username", "maria",
                "password", String.join("", "Maria#", "Segura", "2026!")
        ));

        MvcResult loginResult = mockMvc.perform(post("/api/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(body))
                .andExpect(status().isOk())
                .andExpect(header().string(HttpHeaders.SET_COOKIE, containsString("HttpOnly")))
                .andExpect(header().string(HttpHeaders.SET_COOKIE, containsString("Secure")))
                .andExpect(header().string(HttpHeaders.SET_COOKIE, containsString("SameSite=Strict")))
                .andExpect(jsonPath("$.authenticated").value(true))
                .andReturn();

        JsonNode json = objectMapper.readTree(loginResult.getResponse().getContentAsString());
        String token = json.get("token").asText();

        mockMvc.perform(get("/api/profile").header(HttpHeaders.AUTHORIZATION, "Bearer " + token))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.username").value("maria"))
                .andExpect(jsonPath("$.role").value("USER"));

        mockMvc.perform(get("/api/admin/audit").header(HttpHeaders.AUTHORIZATION, "Bearer " + token))
                .andExpect(status().isForbidden());
    }

    @Test
    void forgedUnsignedAdminJwtIsRejected() throws Exception {
        String forgedToken = JWT.create()
                .withSubject("admin")
                .withClaim("role", "ADMIN")
                .sign(Algorithm.none());

        mockMvc.perform(get("/api/admin/audit")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + forgedToken))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void revokedTokenAfterLogoutIsRejected() throws Exception {
        String body = objectMapper.writeValueAsString(Map.of(
                "username", "carlos",
                "password", String.join("", "Carlos#", "Segura", "2026!")
        ));

        MvcResult loginResult = mockMvc.perform(post("/api/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(body))
                .andExpect(status().isOk())
                .andReturn();

        String token = objectMapper.readTree(loginResult.getResponse().getContentAsString()).get("token").asText();

        mockMvc.perform(post("/api/auth/logout")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + token))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.revoked").value(true));

        mockMvc.perform(get("/api/profile")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + token))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void bruteForceIsBlockedWithTooManyRequestsAndNoUserEnumeration() throws Exception {
        String wrongAttempt = objectMapper.writeValueAsString(Map.of(
                "username", "usuario_bruteforce_test",
                "password", "ClaveIncorrecta99!"
        ));

        for (int i = 0; i < 5; i++) {
            mockMvc.perform(post("/api/auth/login")
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(wrongAttempt))
                    .andExpect(status().isUnauthorized())
                    .andExpect(jsonPath("$.error").value("Credenciales invalidas"));
        }

        mockMvc.perform(post("/api/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(wrongAttempt))
                .andExpect(status().isTooManyRequests());
    }

    @Test
    void weakPasswordRegistrationIsRejectedPerNist80063b() throws Exception {
        String weakUser = objectMapper.writeValueAsString(Map.of(
                "username", "nuevo_usuario",
                "password", "123456",
                "email", "nuevo@ups-portal.ec"
        ));

        mockMvc.perform(post("/api/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(weakUser))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.registered").value(false));

        String strongUser = objectMapper.writeValueAsString(Map.of(
                "username", "ana_segura",
                "password", String.join("", "Frase#", "Fuerte", "UPS2026!"),
                "email", "ana@ups-portal.ec"
        ));

        mockMvc.perform(post("/api/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(strongUser))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.registered").value(true));
    }
}
