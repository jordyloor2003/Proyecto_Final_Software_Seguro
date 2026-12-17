package ec.edu.ups.ssdlc.seguro;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

/**
 * Aplicacion Spring Boot segura con multiples tecnicas de mitigacion contra
 * OWASP A07:2025 - Authentication Failures, alineadas con OWASP ASVS v4/v5 y NIST SP 800-63B.
 */
@SpringBootApplication
public class SecureAuthApplication {

    public static void main(String[] args) {
        SpringApplication.run(SecureAuthApplication.class, args);
    }
}
