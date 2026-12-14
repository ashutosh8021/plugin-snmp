package io.kestra.plugin.snmp;

import java.util.Arrays;
import java.util.List;

import org.snmp4j.security.AuthHMAC128SHA224;
import org.snmp4j.security.AuthHMAC192SHA256;
import org.snmp4j.security.AuthHMAC256SHA384;
import org.snmp4j.security.AuthHMAC384SHA512;
import org.snmp4j.security.AuthMD5;
import org.snmp4j.security.AuthSHA;
import org.snmp4j.security.PrivAES128;
import org.snmp4j.security.PrivAES192;
import org.snmp4j.security.PrivAES256;
import org.snmp4j.security.PrivDES;
import org.snmp4j.security.SecurityLevel;
import org.snmp4j.smi.OID;

import io.kestra.core.models.property.Property;
import io.kestra.core.models.tasks.Task;
import io.kestra.core.runners.RunContext;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import lombok.*;
import lombok.experimental.SuperBuilder;
import io.kestra.core.models.annotations.PluginProperty;

@Getter
@NoArgsConstructor
@SuperBuilder
public abstract class AbstractSnmpTask extends Task {
    @Schema(title = "Resolve target host", description = "Hostname or IP of the SNMP manager; defaults to localhost")
    @Builder.Default
    @PluginProperty(group = "connection")
    protected Property<String> host = Property.ofValue("localhost");

    @Schema(title = "Set SNMP manager port", description = "UDP port for traps/informs; defaults to 162")
    @Builder.Default
    @PluginProperty(group = "connection")
    protected Property<Integer> port = Property.ofValue(162);

    @Schema(title = "Select SNMP version", description = "One of v1, v2c, v3; defaults to v2c")
    @Builder.Default
    @PluginProperty(group = "advanced")
    protected Property<String> snmpVersion = Property.ofValue("v2c");

    @Schema(title = "Community string (v1/v2c)", description = "Plaintext community for v1/v2c; ignored for v3")
    @PluginProperty(secret = true, group = "advanced")
    @ToString.Exclude
    protected Property<String> community;

    @Schema(
        title = "SNMPv3 security settings",
        description = """
            Username and optional auth/privacy protocols required for v3.
            Prefer `SHA256` or higher for authentication and `AES128` for privacy."""
    )
    @PluginProperty(group = "advanced")
    protected Property<V3Security> v3;

    @Schema(title = "Trap or notification OID", description = "OID for the trap/inform type; required")
    @NotNull
    @PluginProperty(group = "main")
    protected Property<String> trapOid;

    @Schema(title = "Additional varbinds", description = "List of extra OID/value pairs appended to the PDU")
    @PluginProperty(group = "advanced")
    protected Property<List<VarBind>> bindings;

    @Schema(title = "Timeout (ms)", description = "Transport timeout per send; defaults to 1500 ms")
    @Builder.Default
    @PluginProperty(group = "advanced")
    protected Property<Integer> timeoutMs = Property.ofValue(1500);

    public static int toSecLevel(AbstractSnmpTask.V3Security sec) {
        boolean auth = sec.getAuthProtocol() != null && !sec.getAuthProtocol().isBlank();
        boolean priv = sec.getPrivProtocol() != null && !sec.getPrivProtocol().isBlank();
        if (auth && priv)
            return SecurityLevel.AUTH_PRIV;
        if (auth)
            return SecurityLevel.AUTH_NOPRIV;
        return SecurityLevel.NOAUTH_NOPRIV;
    }

    public static void warnWeakProtocols(RunContext runContext, V3Security sec) {
        if (sec.getAuthProtocol() != null && !sec.getAuthProtocol().isBlank()
            && AuthProtocol.fromStringEnum(sec.getAuthProtocol()).isWeak()) {
            runContext.logger().warn("SNMPv3 auth protocol '{}' is cryptographically weak and deprecated; prefer SHA256 or higher.", sec.getAuthProtocol());
        }
        if (sec.getPrivProtocol() != null && !sec.getPrivProtocol().isBlank()
            && PrivProtocol.fromStringEnum(sec.getPrivProtocol()).isWeak()) {
            runContext.logger().warn("SNMPv3 privacy protocol '{}' is cryptographically weak and deprecated; prefer AES128 or higher.", sec.getPrivProtocol());
        }
    }

    @Getter
    @AllArgsConstructor
    public enum AuthProtocol {
        /**
         * @deprecated MD5 is cryptographically broken (CWE-327) and should not be used for new
         * configurations. Retained only for compatibility with legacy devices that support no
         * stronger algorithm. Prefer SHA256 or higher.
         */
        @Deprecated
        MD5(AuthMD5.ID),
        /**
         * @deprecated SHA-1 is considered weak (CWE-327) and should not be used for new
         * configurations. Retained only for compatibility with legacy devices that support no
         * stronger algorithm. Prefer SHA256 or higher.
         */
        @Deprecated
        SHA(AuthSHA.ID),
        SHA224(AuthHMAC128SHA224.ID),
        SHA256(AuthHMAC192SHA256.ID),
        SHA384(AuthHMAC256SHA384.ID),
        SHA512(AuthHMAC384SHA512.ID);

        private final OID oid;

        public static OID fromString(String name) {
            if (name == null)
                return null;
            return Arrays.stream(values())
                .filter(p -> p.name().equalsIgnoreCase(name))
                .map(AuthProtocol::getOid)
                .findFirst()
                .orElseThrow(() -> new IllegalArgumentException("Unsupported auth protocol: " + name));
        }

        public static AuthProtocol fromStringEnum(String name) {
            return Arrays.stream(values())
                .filter(p -> p.name().equalsIgnoreCase(name))
                .findFirst()
                .orElseThrow(() -> new IllegalArgumentException("Unsupported auth protocol: " + name));
        }

        public boolean isWeak() {
            return this == MD5 || this == SHA;
        }
    }

    @Getter
    @AllArgsConstructor
    public enum PrivProtocol {
        /**
         * @deprecated DES is cryptographically broken (CWE-327, 56-bit key) and should not be used
         * for new configurations. Retained only for compatibility with legacy devices that support
         * no stronger algorithm. Prefer AES128 or higher.
         */
        @Deprecated
        DES(PrivDES.ID),
        AES128(PrivAES128.ID),
        AES192(PrivAES192.ID),
        AES256(PrivAES256.ID);

        private final OID oid;

        public static OID fromString(String name) {
            if (name == null)
                return null;
            return Arrays.stream(values())
                .filter(p -> p.name().equalsIgnoreCase(name))
                .map(PrivProtocol::getOid)
                .findFirst()
                .orElseThrow(() -> new IllegalArgumentException("Unsupported privacy protocol: " + name));
        }

        public static PrivProtocol fromStringEnum(String name) {
            return Arrays.stream(values())
                .filter(p -> p.name().equalsIgnoreCase(name))
                .findFirst()
                .orElseThrow(() -> new IllegalArgumentException("Unsupported privacy protocol: " + name));
        }

        public boolean isWeak() {
            return this == DES;
        }
    }

    @Builder
    @Getter
    @NoArgsConstructor
    @AllArgsConstructor
    public static class VarBind {
        @NotBlank
        @Schema(title = "OID", description = "OID of the variable binding (e.g. 1.3.6.1.2.1.1.3.0)")
        @PluginProperty(group = "advanced")
        private Property<String> oid;

        @NotNull
        @Schema(title = "Value", description = "String value to send for this OID")
        @PluginProperty(group = "main")
        private Property<String> value;
    }

    @Builder
    @Getter
    @NoArgsConstructor
    @AllArgsConstructor
    public static class V3Security {
        @NotBlank
        @Schema(title = "Username", description = "SNMPv3 user name; required when using v3")
        @PluginProperty(secret = true, group = "connection")
        private String username;

        @Schema(
            title = "Auth protocol",
            description = """
                Authentication protocol for SNMPv3: `SHA256` (recommended), `SHA384`, `SHA512`, `SHA224`, or legacy `MD5` / `SHA` (SHA-1); blank disables authentication.
                `MD5` and `SHA` (SHA-1) are legacy, cryptographically weak (CWE-327), and deprecated — retained only for compatibility with old devices that support no stronger algorithm. Prefer `SHA256` or higher."""
        )
        @PluginProperty(group = "connection")
        private String authProtocol;

        @Schema(title = "Auth password", description = "Password for the chosen auth protocol; optional when auth is disabled")
        @PluginProperty(secret = true, group = "connection")
        private String authPassword;

        @Schema(
            title = "Privacy protocol",
            description = """
                Privacy (encryption) protocol for SNMPv3: `AES128` (recommended), `AES192`, `AES256`, or legacy `DES`; blank disables encryption.
                `AES192` and `AES256` use SNMP4J's non-standard key extension (RFC 3826 standardizes only AES-128) and must match what the receiving manager expects.
                `DES` is legacy, cryptographically weak (CWE-327, 56-bit key), and deprecated — retained only for compatibility with old devices that support no stronger algorithm. Prefer `AES128`."""
        )
        @PluginProperty(group = "advanced")
        private String privProtocol;

        @Schema(title = "Privacy password", description = "Password for the chosen privacy protocol; optional when privacy is disabled")
        @PluginProperty(secret = true, group = "connection")
        private String privPassword;

        @Schema(
            title = "SNMPv3 local engine ID",
            description = """
                Hex-encoded engine ID of this sender, 5 to 32 octets (e.g. `80001f8880c0a80001`); a `0x` prefix and `:` separators are accepted.
                For `SendTrap` it is the authoritative engine ID of the trap: set it when the manager binds the v3 user to a fixed engine ID (`createUser -e` in Net-SNMP).
                For `SendInform` the manager is authoritative and its engine ID is discovered, so this only sets the local engine ID.
                When unset, a random engine ID is generated on every run."""
        )
        @PluginProperty(group = "advanced")
        private String engineId;
    }
}
