# Proyecto OWASP A07:2025 — Authentication Failures (Grupo 5)

**Universidad Politécnica Salesiana (UPS) — Diseño y Desarrollo de Software Seguro**  
**Docente:** Ing. Lilian Benavides, MSc.  
**Categoría asignada:** **A07:2025 – Authentication Failures** *(antes Identification and Authentication Failures)*

> **Base Open-Source:** Adaptado de los módulos `authentication`, `jwt` y `sessionManagement` del proyecto flagship de OWASP [**SasanLabs/VulnerableApp**](https://github.com/SasanLabs/VulnerableApp) (Licencia Apache 2.0), portado a un entorno modular **Java 21 + Spring Boot 3.4 + Maven** enfocado exclusivamente en la categoría **OWASP A07:2025**.

---

## Estructura del Proyecto

```text
Proyecto_OWASP_A07_Grupo5/
├── sonarqube-docker/            # Docker Compose del Taller 6 (SonarQube Community + PostgreSQL 17, puerto 9001)
├── app-vulnerable/              # Versión vulnerable (Spring Boot, puerto 8080)
├── app-seguro/                  # Versión mitigada (Spring Boot + BCrypt + JWT HS256 + Rate Limit, puerto 8081)
├── exploits/
│   └── demo_ataques.py          # Script reproducible del escenario exitoso y los 4 vectores de ataque
├── evidencias/                  # Reportes JSON/TXT y capturas reales de SonarQube (Antes/Después) y ataques
├── .github/workflows/           # Pipeline CI/CD SSDLC con SonarQube Quality Gate
├── docs/
│   └── Informe_OWASP_A07_Grupo5.docx
└── presentacion/
    └── Presentacion_OWASP_A07_Grupo5.pptx
```

---

## 1. Levantar SonarQube Local (Taller 6)

```powershell
cd sonarqube-docker
docker compose up -d
```

- Acceder en el navegador a: **http://localhost:9001**
- Credenciales iniciales (Taller 6): `admin` / `admin` (cambiar la contraseña al primer ingreso).
- Opcional (Taller 6): habilitar el plugin `Dependency-Check` en `Administration -> Marketplace`.

---

## 2. Ejecutar y Probar las Aplicaciones + Vectores de Ataque

### Terminal 1 — Aplicación Vulnerable (puerto 8080)
```powershell
cd app-vulnerable
mvn spring-boot:run
```
Abrir en el navegador: **http://localhost:8080**

### Terminal 2 — Aplicación Segura (puerto 8081)
```powershell
cd app-seguro
mvn spring-boot:run
```
Abrir en el navegador: **http://localhost:8081**

### Terminal 3 — Reproducir Escenario Exitoso y Vectores de Ataque
```powershell
python exploits/demo_ataques.py all
```

---

## 3. Ejecutar Análisis con SonarQube y SonarQube for IDE

### En VS Code (SonarQube for IDE)
1. Abrir la carpeta `Proyecto_OWASP_A07_Grupo5` en VS Code.
2. Abrir `app-vulnerable/src/main/java/ec/edu/ups/ssdlc/vulnerable/service/VulnerableJwtService.java`, `VulnerableAuthService.java` y `VulnerableAuthController.java`.
3. En la pestaña **Problems** de VS Code se muestran las alertas de **SonarQube for IDE** en tiempo real (`java:S5659`, `java:S2068`, `java:S3330`, `java:S2092`, `java:S4790`, `java:S2245`).
4. Abrir las clases equivalentes en `app-seguro/` y verificar **0 alertas de seguridad**.

### En SonarQube Server (http://localhost:9001)
Reemplaza `<TU_TOKEN>` por el token generado en SonarQube (`My Account -> Security -> Generate Tokens`):

```powershell
# Análisis ANTES (Vulnerable)
cd app-vulnerable
mvn clean verify sonar:sonar -Dsonar.host.url=http://localhost:9001 -Dsonar.token=<TU_TOKEN>

# Análisis DESPUÉS (Seguro)
cd ..\app-seguro
mvn clean verify sonar:sonar -Dsonar.host.url=http://localhost:9001 -Dsonar.token=<TU_TOKEN>
```
