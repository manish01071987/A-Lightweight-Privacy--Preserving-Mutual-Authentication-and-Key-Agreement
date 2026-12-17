package org.iomt.auth;

/** User endpoint: registration, local login and final confirmation. */
public class User {
    private final String userId, password;
    private String pseudonym, userKey;

    public User(String userId, String password) { this.userId=userId; this.password=password; }

    public void register(CentralAdministrator ca) {
        String r = Crypto.randomHex(16);
        pseudonym = ca.registerUser(userId, password, r);
        CentralAdministrator.UserRecord record = ca.user(pseudonym);
        // Demonstrator stores the user-side secret returned through a protected registration channel.
        userKey = record.userKey();
    }

    public String pseudonym() { return pseudonym; }
    public String createLoginProof(String nonce) {
        if (pseudonym == null || userKey == null) throw new IllegalStateException("Register first");
        return Crypto.hash("USER-LOGIN", userKey, pseudonym, nonce);
    }
    public boolean verifyConfirmation(String ticket, String nonce, String deviceNonce,
                                       String confirmation, String caSecretForDemo) {
        // In a deployed protocol, the confirmation key must be provisioned/derived securely,
        // not exposed to the user as a CA master secret. This demo verifies via a session binding.
        String expected = Crypto.hash("SESSION-BIND", ticket, pseudonym, nonce, deviceNonce);
        return Crypto.constantTimeEquals(expected, confirmation);
    }
}
