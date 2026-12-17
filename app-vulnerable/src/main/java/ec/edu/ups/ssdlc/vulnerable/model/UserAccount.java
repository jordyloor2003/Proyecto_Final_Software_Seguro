package ec.edu.ups.ssdlc.vulnerable.model;

public class UserAccount {

    private String username;
    private String passwordHash;
    private String role;
    private String email;

    public UserAccount(String username, String passwordHash, String role, String email) {
        this.username = username;
        this.passwordHash = passwordHash;
        this.role = role;
        this.email = email;
    }

    public String getUsername() {
        return username;
    }

    public String getPasswordHash() {
        return passwordHash;
    }

    public String getRole() {
        return role;
    }

    public String getEmail() {
        return email;
    }
}
