package org.iomt.auth;

/** IoMT sensor/device endpoint. */
public class IoMTDevice {
    private final String deviceId, gatewayId;
    private String deviceKey;

    public IoMTDevice(String deviceId, String gatewayId) {
        this.deviceId=deviceId; this.gatewayId=gatewayId;
    }
    public void register(CentralAdministrator ca) {
        deviceKey = ca.registerDevice(deviceId, gatewayId, Crypto.randomHex(16));
    }
    public String deviceId() { return deviceId; }

    public String respondToChallenge(String ticket, String userNonce, String challenge) {
        if (deviceKey == null) throw new IllegalStateException("Device not registered");
        String[] p = challenge.split(":", 2);
        if (p.length != 2) return null;
        String deviceNonce = p[0];
        String expectedChallenge = Crypto.hash("CA-TO-DEVICE", ticket, deviceKey, userNonce, deviceNonce);
        if (!Crypto.constantTimeEquals(expectedChallenge, p[1])) return null;
        return Crypto.hash("DEVICE-RESPONSE", deviceKey, ticket, userNonce, deviceNonce);
    }
}
