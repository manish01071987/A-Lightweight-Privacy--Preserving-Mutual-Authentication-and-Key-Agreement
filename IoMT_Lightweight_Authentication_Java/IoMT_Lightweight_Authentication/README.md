# Lightweight Privacy-Preserving IoMT Authentication — Java demonstrator

## Requirements
- JDK 17+
- Maven 3.8+

## Run
```bash
mvn clean package
mvn exec:java -Dexec.mainClass=org.iomt.auth.ProtocolDemo
```
If the Maven exec plugin is not available, run:
```bash
mvn package
java -cp target/classes org.iomt.auth.ProtocolDemo
```

## Included
- Central Administrator (CA), User, IoMT Gateway and IoMT Device entities
- Registration and authentication flow
- SHA-256, XOR helper, random nonces and pseudonymous identity derivation
- Device challenge/response and session-key derivation
- Local timing and configured communication-cost calculation

## Important reproducibility limitation
In the supplied manuscript, the mathematical symbols and most steps in Algorithms 1, 2 and 3 are blank or missing (Sections 4.1–4.3, approximately pages 7–10). Therefore, the exact protocol equations cannot be recovered reliably from this file. This project is a clearly labelled reference reconstruction based on the narrative, not a claim that it exactly implements the published equations.

The paper reports 11 SHA-256 operations overall (including registration), 9 in login/authentication, 1536 communication bits across 6 messages, and an assumed 1 Mbps link. This demo prints actual JVM timings, which will vary by hardware, JDK, warm-up and runtime. The configured 1536-bit figure is shown separately and should be replaced with exact field-by-field packet sizes once the missing message formats are supplied.

## Security note
This is research prototype code, not production-ready medical-device security. It uses a simplified trust model and does not implement secure transport, protected key storage, password-hardening, replay-state persistence, formal RoR verification, or a complete adversarial protocol implementation. Do not deploy with real patient data or devices.
