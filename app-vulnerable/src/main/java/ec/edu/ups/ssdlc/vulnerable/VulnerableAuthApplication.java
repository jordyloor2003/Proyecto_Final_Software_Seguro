package ec.edu.ups.ssdlc.vulnerable;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

/**
 * Aplicacion Spring Boot con vulnerabilidades intencionales de categoria
 * OWASP A07:2025 - Authentication Failures.
 *
 * Basada y adaptada de los modulos de autenticacion, JWT y gestion de sesiones
 * del proyecto open-source OWASP VulnerableApp (https://github.com/SasanLabs/VulnerableApp).
 */
@SpringBootApplication
public class VulnerableAuthApplication {

    public static void main(String[] args) {
        SpringApplication.run(VulnerableAuthApplication.class, args);
    }
}
