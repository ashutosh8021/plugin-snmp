package io.kestra.plugin.snmp;

import java.lang.reflect.Proxy;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

import org.junit.jupiter.api.Test;
import org.slf4j.Logger;
import org.snmp4j.security.AuthHMAC192SHA256;
import org.snmp4j.security.AuthMD5;
import org.snmp4j.security.AuthSHA;
import org.snmp4j.security.SecurityProtocols;
import org.snmp4j.smi.OctetString;
import org.snmp4j.transport.DefaultUdpTransportMapping;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.*;
import static org.junit.jupiter.api.Assertions.assertThrows;

class SnmpSessionTest {
    @Test
    void parseEngineId_acceptsPlainPrefixedAndColonSeparatedHex() {
        var expected = new OctetString(new byte[] { (byte) 0x80, 0x00, 0x1f, (byte) 0x88, (byte) 0x80, (byte) 0xc0, (byte) 0xa8, 0x00, 0x01 });

        assertThat(SnmpSession.parseEngineId("80001f8880c0a80001"), is(expected));
        assertThat(SnmpSession.parseEngineId(" 0x80001F8880C0A80001 "), is(expected));
        assertThat(SnmpSession.parseEngineId("80:00:1f:88:80:c0:a8:00:01"), is(expected));
    }

    @Test
    void parseEngineId_rejectsNonHex() {
        var e = assertThrows(IllegalArgumentException.class, () -> SnmpSession.parseEngineId("80001f88zz"));

        assertThat(e.getMessage(), containsString("expected hex digits"));
    }

    @Test
    void parseEngineId_rejectsLengthOutside5To32Octets() {
        var tooShort = assertThrows(IllegalArgumentException.class, () -> SnmpSession.parseEngineId("80001f88"));
        var tooLong = assertThrows(IllegalArgumentException.class, () -> SnmpSession.parseEngineId("80".repeat(33)));

        assertThat(tooShort.getMessage(), containsString("must be 5 to 32 octets, got 4"));
        assertThat(tooLong.getMessage(), containsString("must be 5 to 32 octets, got 33"));
    }

    @Test
    void engineTime_followsTheWallClockSoItGrowsAcrossRuns() {
        var first = SnmpSession.engineTime(Instant.parse("2026-12-09T10:00:00Z"));
        var later = SnmpSession.engineTime(Instant.parse("2026-12-09T10:03:00Z"));

        assertThat(first, greaterThan(0));
        assertThat(later - first, is(180));
    }

    @Test
    void open_doesNotEnableLegacyAuthProtocolsByDefault() throws Exception {
        try (var snmp = SnmpSession.open(new DefaultUdpTransportMapping(), null)) {
            var protocols = snmp.getUSM().getSecurityProtocols();

            assertThat(protocols, not(sameInstance(SecurityProtocols.getInstance())));
            assertThat(protocols.getAuthenticationProtocol(AuthHMAC192SHA256.ID), notNullValue());
            assertThat(protocols.getAuthenticationProtocol(AuthMD5.ID), nullValue());
            assertThat(protocols.getAuthenticationProtocol(AuthSHA.ID), nullValue());
        }
    }

    @Test
    void enableLegacyAuthProtocol_enablesOnlyTheSelectedOne() {
        var protocols = new SecurityProtocols(SecurityProtocols.SecurityProtocolSet.none);

        SnmpSession.enableLegacyAuthProtocol(protocols, AuthHMAC192SHA256.ID);
        assertThat(protocols.getAuthenticationProtocol(AuthMD5.ID), nullValue());
        assertThat(protocols.getAuthenticationProtocol(AuthSHA.ID), nullValue());

        SnmpSession.enableLegacyAuthProtocol(protocols, AuthMD5.ID);
        assertThat(protocols.getAuthenticationProtocol(AuthMD5.ID), notNullValue());
        assertThat(protocols.getAuthenticationProtocol(AuthSHA.ID), nullValue());

        SnmpSession.enableLegacyAuthProtocol(protocols, AuthSHA.ID);
        assertThat(protocols.getAuthenticationProtocol(AuthSHA.ID), notNullValue());
    }

    @Test
    void enableLegacyAuthProtocol_keepsTheProtocolAlreadyRegistered() {
        var protocols = new SecurityProtocols(SecurityProtocols.SecurityProtocolSet.none);

        SnmpSession.enableLegacyAuthProtocol(protocols, AuthMD5.ID);
        var first = protocols.getAuthenticationProtocol(AuthMD5.ID);
        SnmpSession.enableLegacyAuthProtocol(protocols, AuthMD5.ID);

        assertThat(protocols.getAuthenticationProtocol(AuthMD5.ID), sameInstance(first));
    }

    // addUser is shared by SendTrap and SendInform, so both log the warning
    @Test
    void addUser_warnsAboutWeakProtocols() throws Exception {
        var warnings = warnings("MD5", "DES");

        assertThat(warnings, hasSize(2));
        assertThat(warnings.get(0), allOf(containsString("auth protocol"), containsString("weak")));
        assertThat(warnings.get(1), allOf(containsString("privacy protocol"), containsString("weak")));
    }

    @Test
    void addUser_doesNotWarnAboutStrongProtocols() throws Exception {
        assertThat(warnings("SHA256", "AES128"), empty());
    }

    private static List<String> warnings(String authProtocol, String privProtocol) throws Exception {
        var warnings = new ArrayList<String>();
        var logger = (Logger) Proxy.newProxyInstance(
            Logger.class.getClassLoader(),
            new Class<?>[] { Logger.class },
            (proxy, method, args) ->
            {
                if (method.getName().equals("warn")) {
                    warnings.add(String.valueOf(args[0]));
                }
                return method.getReturnType() == boolean.class ? Boolean.FALSE : null;
            }
        );
        try (var snmp = SnmpSession.open(new DefaultUdpTransportMapping(), null)) {
            SnmpSession.addUser(
                snmp,
                AbstractSnmpTask.V3Security.builder()
                    .username("legacy")
                    .authProtocol(authProtocol)
                    .authPassword("legacy-auth-pass")
                    .privProtocol(privProtocol)
                    .privPassword("legacy-priv-pass")
                    .build(),
                logger
            );
        }
        return warnings;
    }
}
