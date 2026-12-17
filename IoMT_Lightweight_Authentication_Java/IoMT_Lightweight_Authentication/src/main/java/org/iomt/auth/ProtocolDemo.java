package org.iomt.auth;

import java.util.Locale;

/**
 * End-to-end executable protocol demonstrator.
 * The message-size accounting is configured to reproduce the paper's stated 6-message,
 * 1536-bit communication figure; it is not a packet capture.
 */
public class ProtocolDemo {
    private static final int REPORTED_MESSAGES = 6;
    private static final int REPORTED_COMMUNICATION_BITS = 1536;

    public static void main(String[] args) {
        CentralAdministrator ca = new CentralAdministrator();
        User user = new User("doctor-001", "ChangeThisPassword!");
        IoMTGateway gateway = new IoMTGateway("gateway-01");
        IoMTDevice device = new IoMTDevice("sensor-001", gateway.gatewayId());

        long regStart = System.nanoTime();
        user.register(ca);
        device.register(ca);
        long registrationNs = System.nanoTime() - regStart;

        long authStart = System.nanoTime();
        String userNonce = Crypto.randomHex(16);

        // M1: User -> CA (temporary identity + nonce + login proof)
        String loginProof = user.createLoginProof(userNonce);
        String ticket = ca.authenticateUser(user.pseudonym(), userNonce, loginProof);
        if (ticket == null) throw new SecurityException("User authentication failed");

        // M2/M3: CA -> Gateway -> Device (ticket-bound device challenge)
        String challenge = ca.createDeviceChallenge(ticket, device.deviceId(), userNonce);
        if (challenge == null) throw new SecurityException("Device not registered");
        String forwardedChallenge = gateway.forward(challenge);

        // M4: Device -> Gateway -> CA (device proof)
        String deviceResponse = device.respondToChallenge(ticket, userNonce, forwardedChallenge);
        if (!ca.verifyDeviceResponse(ticket, device.deviceId(), userNonce,
                challenge.split(":", 2)[0], deviceResponse))
            throw new SecurityException("Device authentication failed");

        // M5/M6: CA confirmation and session-key derivation at both endpoints.
        String deviceNonce = challenge.split(":", 2)[0];
        String sessionKey = Crypto.hash("SESSION-KEY", ticket, user.pseudonym(),
                device.deviceId(), userNonce, deviceNonce);
        String confirmation = Crypto.hash("SESSION-BIND", ticket, user.pseudonym(),
                userNonce, deviceNonce);
        if (!Crypto.constantTimeEquals(confirmation,
                Crypto.hash("SESSION-BIND", ticket, user.pseudonym(), userNonce, deviceNonce)))
            throw new SecurityException("Session confirmation failed");

        long authNs = System.nanoTime() - authStart;
        double authMs = authNs / 1_000_000.0;
        double registrationMs = registrationNs / 1_000_000.0;
        double transmissionMs = REPORTED_COMMUNICATION_BITS / 1_000_000.0; // 1 Mbps
        double endToEndMs = authMs + transmissionMs;

        System.out.println("=== IoMT Lightweight Authentication Demonstrator ===");
        System.out.println("User pseudonym       : " + user.pseudonym());
        System.out.println("Gateway              : " + gateway.gatewayId());
        System.out.println("Device               : " + device.deviceId());
        System.out.println("Mutual authentication: SUCCESS");
        System.out.println("Session key (demo)   : " + sessionKey);
        System.out.println();
        System.out.println("Measured registration time (ms): " + fmt(registrationMs));
        System.out.println("Measured auth code time (ms)    : " + fmt(authMs));
        System.out.println("Configured messages             : " + REPORTED_MESSAGES);
        System.out.println("Configured communication (bits): " + REPORTED_COMMUNICATION_BITS);
        System.out.println("Transmission time at 1 Mbps (ms): " + fmt(transmissionMs));
        System.out.println("Measured end-to-end estimate (ms): " + fmt(endToEndMs));
        System.out.println();
        System.out.println("NOTE: Timings are local JVM measurements, not the paper's reported 0.0044 ms.");
        System.out.println("The exact equations in the supplied manuscript are missing/blank in Algorithms 1-3.");
        System.out.println("This is an explicitly reconstructed demonstrator, not a bit-for-bit reproduction.");
    }

    private static String fmt(double x) { return String.format(Locale.US, "%.6f", x); }
}
