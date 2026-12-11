package io.kestra.plugin.snmp;

import java.time.Instant;
import java.util.HexFormat;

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

    // One dispatcher, MPv3, USM and set of security protocols per run: nothing is registered in the JVM-wide SecurityModels or
    // SecurityProtocols, so concurrent runs don't share users, and a run that enables a legacy protocol doesn't enable it for others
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

    static void addUser(Snmp snmp, AbstractSnmpTask.V3Security sec) {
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

    // SNMP4J 3 no longer registers MD5 and SHA-1 by default, as they are weak; they are enabled for this run only when the user picks
    // one of them for a legacy device
    static void enableLegacyAuthProtocol(SecurityProtocols protocols, OID authProtocol) {
        if (AuthMD5.ID.equals(authProtocol) && protocols.getAuthenticationProtocol(AuthMD5.ID) == null) {
            protocols.addAuthenticationProtocol(new AuthMD5());
        } else if (AuthSHA.ID.equals(authProtocol) && protocols.getAuthenticationProtocol(AuthSHA.ID) == null) {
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
