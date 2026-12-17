package ec.edu.ups.ssdlc.seguro.model;

public record UserAccount(String username, String bcryptHash, String role, String email) {
}
