package io.kestra.plugin.snmp;

import java.time.Instant;
import java.util.HexFormat;

import org.snmp4j.MessageDispatcherImpl;
import org.snmp4j.Snmp;
import org.snmp4j.TransportMapping;
import org.snmp4j.mp.MPv1;
import org.snmp4j.mp.MPv2c;
import org.snmp4j.mp.MPv3;
import org.snmp4j.security.SecurityProtocols;
import org.snmp4j.security.USM;
import org.snmp4j.security.UsmUser;
import org.snmp4j.smi.OctetString;

final class SnmpSession {
    // A trap receiver rejects a message whose engineTime is more than 150 s behind the last one seen for that engine ID (RFC 3414 3.2.7),
    // so engineBoots stays fixed and engineTime counts wall-clock seconds from this epoch: it keeps growing across runs and workers.
    static final int ENGINE_BOOTS = 1;
    static final long ENGINE_TIME_EPOCH_SECONDS = Instant.parse("2020-01-01T00:00:00Z").getEpochSecond();

    private SnmpSession() {
    }

    // One dispatcher, MPv3 and USM per run: nothing is registered in the JVM-wide SecurityModels, so concurrent runs don't share users
    static Snmp open(TransportMapping<?> transport, String engineIdHex) {
        SecurityProtocols.getInstance().addDefaultProtocols();

        var engineId = engineIdHex == null || engineIdHex.isBlank() ? new OctetString(MPv3.createLocalEngineID()) : parseEngineId(engineIdHex);
        var usm = new USM(SecurityProtocols.getInstance(), engineId, ENGINE_BOOTS);
        usm.setLocalEngine(engineId, ENGINE_BOOTS, engineTime(Instant.now()));

        var dispatcher = new MessageDispatcherImpl();
        dispatcher.addMessageProcessingModel(new MPv1());
        dispatcher.addMessageProcessingModel(new MPv2c());
        dispatcher.addMessageProcessingModel(new MPv3(usm));
        return new Snmp(dispatcher, transport);
    }

    static void addUser(Snmp snmp, AbstractSnmpTask.V3Security sec) {
        var username = new OctetString(sec.getUsername());
        snmp.getUSM().addUser(
            username,
            new UsmUser(
                username,
                AbstractSnmpTask.AuthProtocol.fromString(sec.getAuthProtocol()),
                sec.getAuthPassword() != null ? new OctetString(sec.getAuthPassword()) : null,
                AbstractSnmpTask.PrivProtocol.fromString(sec.getPrivProtocol()),
                sec.getPrivPassword() != null ? new OctetString(sec.getPrivPassword()) : null
            )
        );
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
