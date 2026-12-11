package io.kestra.plugin.snmp;

import java.time.Instant;
import java.util.HexFormat;

import org.slf4j.Logger;
import org.snmp4j.MessageDispatcherImpl;
import org.snmp4j.Snmp;
import org.snmp4j.TransportMapping;
import org.snmp4j.mp.CounterSupport;
import org.snmp4j.mp.MPv1;
import org.snmp4j.mp.MPv2c;
import org.snmp4j.mp.MPv3;
import org.snmp4j.security.AuthMD5;
import org.snmp4j.security.AuthSHA;
import org.snmp4j.security.SecurityModel;
import org.snmp4j.security.SecurityModels;
import org.snmp4j.security.SecurityProtocols;
import org.snmp4j.security.USM;
import org.snmp4j.security.UsmUser;
import org.snmp4j.smi.OID;
import org.snmp4j.smi.OctetString;

final class SnmpSession {
    // A trap receiver rejects a message whose engineTime is more than 150 s behind the last one seen for that engine ID (RFC 3414 3.2.7),
    // so engineBoots stays fixed and engineTime counts wall-clock seconds from this epoch: it keeps growing across runs and workers.
    static final int ENGINE_BOOTS = 1;
    static final long ENGINE_TIME_EPOCH_SECONDS = Instant.parse("2020-01-01T00:00:00Z").getEpochSecond();

    private SnmpSession() {
    }

    // Per-run MPv3, USM and SecurityProtocols, so runs never share users or legacy protocols
    static Snmp open(TransportMapping<?> transport, String engineIdHex) {
        var protocols = new SecurityProtocols(SecurityProtocols.SecurityProtocolSet.none);
        protocols.addDefaultProtocols();

        var engineId = engineIdHex == null || engineIdHex.isBlank() ? new OctetString(MPv3.createLocalEngineID()) : parseEngineId(engineIdHex);
        var usm = new USM(protocols, engineId, ENGINE_BOOTS);
        usm.setLocalEngine(engineId, ENGINE_BOOTS, engineTime(Instant.now()));

        var dispatcher = new MessageDispatcherImpl();
        dispatcher.addMessageProcessingModel(new MPv1());
        dispatcher.addMessageProcessingModel(new MPv2c());
        dispatcher.addMessageProcessingModel(
            new MPv3(engineId.getValue(), null, protocols, SecurityModels.getCollection(new SecurityModel[] { usm }), CounterSupport.getInstance())
        );
        return new Snmp(dispatcher, transport);
    }

    static void addUser(Snmp snmp, AbstractSnmpTask.V3Security sec, Logger logger) {
        if (
            sec.getAuthProtocol() != null && !sec.getAuthProtocol().isBlank()
                && AbstractSnmpTask.AuthProtocol.fromStringEnum(sec.getAuthProtocol()).isWeak()
        ) {
            logger.warn("SNMPv3 auth protocol '{}' is cryptographically weak and deprecated; prefer SHA256 or higher.", sec.getAuthProtocol());
        }
        if (
            sec.getPrivProtocol() != null && !sec.getPrivProtocol().isBlank()
                && AbstractSnmpTask.PrivProtocol.fromStringEnum(sec.getPrivProtocol()).isWeak()
        ) {
            logger.warn("SNMPv3 privacy protocol '{}' is cryptographically weak and deprecated; prefer AES128 or higher.", sec.getPrivProtocol());
        }

        var username = new OctetString(sec.getUsername());
        var authProtocol = AbstractSnmpTask.AuthProtocol.fromString(sec.getAuthProtocol());
        enableLegacyAuthProtocol(snmp.getUSM().getSecurityProtocols(), authProtocol);
        snmp.getUSM().addUser(
            username,
            new UsmUser(
                username,
                authProtocol,
                sec.getAuthPassword() != null ? new OctetString(sec.getAuthPassword()) : null,
                AbstractSnmpTask.PrivProtocol.fromString(sec.getPrivProtocol()),
                sec.getPrivPassword() != null ? new OctetString(sec.getPrivPassword()) : null
            )
        );
    }

    // SNMP4J 3 dropped MD5 and SHA-1 from its defaults, so they are added only for a run that selects one
    static void enableLegacyAuthProtocol(SecurityProtocols protocols, OID authProtocol) {
        if (AuthMD5.ID.equals(authProtocol)) {
            protocols.addAuthenticationProtocol(new AuthMD5());
        } else if (AuthSHA.ID.equals(authProtocol)) {
            protocols.addAuthenticationProtocol(new AuthSHA());
        }
    }

    static int engineTime(Instant now) {
        return (int) (now.getEpochSecond() - ENGINE_TIME_EPOCH_SECONDS);
    }

    static OctetString parseEngineId(String hex) {
        var normalized = hex.strip();
        if (normalized.regionMatches(true, 0, "0x", 0, 2)) {
            normalized = normalized.substring(2);
        }
        normalized = normalized.replace(":", "");

        byte[] bytes;
        try {
            bytes = HexFormat.of().parseHex(normalized);
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("Invalid SNMPv3 engineId '" + hex + "': expected hex digits, e.g. 80001f8880c0a80001", e);
        }
        if (bytes.length < MPv3.MINLEN_ENGINE_ID || bytes.length > MPv3.MAXLEN_ENGINE_ID) {
            throw new IllegalArgumentException(
                "Invalid SNMPv3 engineId '" + hex + "': must be " + MPv3.MINLEN_ENGINE_ID + " to " + MPv3.MAXLEN_ENGINE_ID + " octets, got " + bytes.length
            );
        }
        return new OctetString(bytes);
    }
}
