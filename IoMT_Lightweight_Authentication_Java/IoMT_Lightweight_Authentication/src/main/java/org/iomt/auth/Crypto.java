package org.iomt.auth;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.HexFormat;

/** Lightweight primitives used by the demonstrator: SHA-256, XOR and fresh nonces. */
public final class Crypto {
    private static final SecureRandom RNG = new SecureRandom();
    private Crypto() {}

    public static byte[] randomBytes(int length) {
        byte[] b = new byte[length]; RNG.nextBytes(b); return b;
    }
    public static String randomHex(int bytes) { return HexFormat.of().formatHex(randomBytes(bytes)); }

    public static byte[] sha256(byte[] input) {
        try { return MessageDigest.getInstance("SHA-256").digest(input); }
        catch (Exception e) { throw new IllegalStateException(e); }
    }
    public static String hash(String... parts) {
        String joined = String.join("|", parts);
        return HexFormat.of().formatHex(sha256(joined.getBytes(StandardCharsets.UTF_8)));
    }
    public static String xorHex(String a, String b) {
        byte[] x = HexFormat.of().parseHex(a), y = HexFormat.of().parseHex(b);
        if (x.length != y.length) throw new IllegalArgumentException("XOR operands must have equal length");
        byte[] z = new byte[x.length];
        for (int i=0;i<x.length;i++) z[i]=(byte)(x[i]^y[i]);
        return HexFormat.of().formatHex(z);
    }
    public static boolean constantTimeEquals(String a, String b) {
        if (a == null || b == null) return false;
        return MessageDigest.isEqual(a.getBytes(StandardCharsets.UTF_8), b.getBytes(StandardCharsets.UTF_8));
    }
}
