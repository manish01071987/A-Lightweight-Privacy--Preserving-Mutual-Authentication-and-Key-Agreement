package org.iomt.auth;

/** Forwards authenticated protocol messages between CA and the constrained device. */
public class IoMTGateway {
    private final String gatewayId;
    public IoMTGateway(String gatewayId) { this.gatewayId = gatewayId; }
    public String gatewayId() { return gatewayId; }
    public String forward(String message) { return message; } // transport abstraction for simulation
}
