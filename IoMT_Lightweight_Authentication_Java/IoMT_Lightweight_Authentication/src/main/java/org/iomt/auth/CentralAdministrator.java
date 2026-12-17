package org.iomt.auth;

import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/** Trusted registration authority and authentication coordinator. */
public class CentralAdministrator {
    private final String masterSecret = Crypto.randomHex(32);
    private final Map<String, UserRecord> users = new ConcurrentHashMap<>();
    private final Map<String, DeviceRecord> devices = new ConcurrentHashMap<>();

    public record UserRecord(String pseudonym, String verifier, String userKey) {}
    public record DeviceRecord(String deviceId, String deviceKey, String gatewayId) {}

    public String registerUser(String userId, String password, String userRandom) {
        String pseudonym = Crypto.hash("UID", userId, userRandom, masterSecret);
        String passwordDerived = Crypto.hash("PWD", password, userRandom);
        String verifier = Crypto.hash("VERIFIER", pseudonym, passwordDerived, masterSecret);
        String userKey = Crypto.hash("USER-KEY", masterSecret, pseudonym);
        users.put(pseudonym, new UserRecord(pseudonym, verifier, userKey));
        return pseudonym;
    }

    public String registerDevice(String deviceId, String gatewayId, String deviceRandom) {
        String deviceKey = Crypto.hash("DEVICE-KEY", masterSecret, deviceId, gatewayId, deviceRandom);
        devices.put(deviceId, new DeviceRecord(deviceId, deviceKey, gatewayId));
        return deviceKey;
    }

    public UserRecord user(String pseudonym) { return users.get(pseudonym); }
    public DeviceRecord device(String deviceId) { return devices.get(deviceId); }

    /** Validate user's fresh login proof and issue a one-session CA ticket for the device. */
    public String authenticateUser(String pseudonym, String userNonce, String proof) {
        UserRecord r = users.get(pseudonym);
        if (r == null) return null;
        String expected = Crypto.hash("USER-LOGIN", r.userKey(), pseudonym, userNonce);
        if (!Crypto.constantTimeEquals(expected, proof)) return null;
        return Crypto.hash("CA-TICKET", masterSecret, pseudonym, userNonce, Crypto.randomHex(16));
    }

    public String createDeviceChallenge(String ticket, String deviceId, String userNonce) {
        DeviceRecord d = devices.get(deviceId);
        if (d == null || ticket == null) return null;
        String deviceNonce = Crypto.randomHex(16);
        return deviceNonce + ":" + Crypto.hash("CA-TO-DEVICE", ticket, d.deviceKey(), userNonce, deviceNonce);
    }

    public boolean verifyDeviceResponse(String ticket, String deviceId, String userNonce,
                                        String deviceNonce, String response) {
        DeviceRecord d = devices.get(deviceId);
        if (d == null || ticket == null) return false;
        String expected = Crypto.hash("DEVICE-RESPONSE", d.deviceKey(), ticket, userNonce, deviceNonce);
        return Crypto.constantTimeEquals(expected, response);
    }

    public String issueUserConfirmation(String ticket, String pseudonym, String userNonce,
                                        String deviceNonce) {
        return Crypto.hash("USER-CONFIRM", masterSecret, ticket, pseudonym, userNonce, deviceNonce);
    }
}
