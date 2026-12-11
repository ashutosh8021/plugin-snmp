package io.kestra.plugin.snmp;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.Executors;

import org.junit.jupiter.api.Test;
import org.snmp4j.security.AuthMD5;
import org.snmp4j.security.AuthSHA;
import org.snmp4j.security.SecurityProtocols;
import org.snmp4j.smi.OID;
import org.snmp4j.smi.OctetString;

import io.kestra.core.junit.annotations.KestraTest;
import io.kestra.core.models.property.Property;
import io.kestra.core.models.tasks.VoidOutput;
import io.kestra.core.runners.RunContextFactory;

import jakarta.inject.Inject;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.*;
import static org.junit.jupiter.api.Assertions.assertThrows;

@KestraTest
class SendTrapTest {
    @Inject
    RunContextFactory runContextFactory;

    @Test
    void testSendV2Trap() throws Exception {
        SendTrap trapTask = SendTrap.builder()
            .host(Property.ofValue("localhost"))
            .port(Property.ofValue(162))
            .snmpVersion(Property.ofValue("v2c"))
            .community(Property.ofValue("public"))
            .trapOid(Property.ofValue("1.3.6.1.4.1.8072.2.3.0.1"))
            .bindings(
                Property.ofValue(
                    List.of(
                        SendTrap.VarBind.builder()
                            .oid(Property.ofValue("1.3.6.1.2.1.1.3.0"))
                            .value(Property.ofValue("12345"))
                            .build(),
                        SendTrap.VarBind.builder()
                            .oid(Property.ofValue("1.3.6.1.2.1.1.5.0"))
                            .value(Property.ofValue("kestra-agent"))
                            .build()
                    )
                )
            )
            .build();

        VoidOutput output = trapTask.run(runContextFactory.of());
    }

    private static final String ENGINE_ID = "80001f8880c0a80001";
    private static final int TRAPS = 40;

    private SendTrap v3Trap(int port, String username, String engineId, String name) {
        return v3Trap(port, username, engineId, name, "SHA256", "AES128");
    }

    private SendTrap v3Trap(int port, String username, String engineId, String name, String authProtocol, String privProtocol) {
        return SendTrap.builder()
            .host(Property.ofValue("127.0.0.1"))
            .port(Property.ofValue(port))
            .snmpVersion(Property.ofValue("v3"))
            .trapOid(Property.ofValue("1.3.6.1.4.1.8072.2.3.0.1"))
            .v3(
                Property.ofValue(
                    AbstractSnmpTask.V3Security.builder()
                        .username(username)
                        .authProtocol(authProtocol)
                        .authPassword(username + "-auth-pass")
                        .privProtocol(privProtocol)
                        .privPassword(privProtocol != null ? username + "-priv-pass" : null)
                        .engineId(engineId)
                        .build()
                )
            )
            .bindings(
                Property.ofValue(
                    List.of(
                        SendTrap.VarBind.builder().oid(Property.ofValue("1.3.6.1.2.1.1.5.0")).value(Property.ofValue(name)).build()
                    )
                )
            )
            .build();
    }

    @Test
    void v3TrapWithEngineId_isDecryptedByAManagerBoundToThatEngineId() throws Exception {
        try (var receiver = new V3TrapReceiver()) {
            receiver.addUser(ENGINE_ID, "kestra", "kestra-auth-pass", "kestra-priv-pass");

            v3Trap(receiver.port(), "kestra", ENGINE_ID, "first").run(runContextFactory.of());
            var pdu = receiver.poll(5000);

            assertThat(pdu, notNullValue());
            assertThat(pdu.getContextEngineID(), is(SnmpSession.parseEngineId(ENGINE_ID)));
            assertThat(pdu.getVariable(new OID("1.3.6.1.2.1.1.5.0")), is(new OctetString("first")));
        }
    }

    @Test
    void v3TrapWithMd5AndDes_isDeliveredToALegacyManager() throws Exception {
        assertLegacyTrapDelivered("MD5", "DES");
    }

    @Test
    void v3TrapWithSha1AndAes128_isDeliveredToALegacyManager() throws Exception {
        assertLegacyTrapDelivered("SHA", "AES128");
    }

    @Test
    void v3TrapWithMd5AndNoPrivacy_isDeliveredToALegacyManager() throws Exception {
        assertLegacyTrapDelivered("MD5", null);
    }

    @Test
    void v3TrapWithSha1AndNoPrivacy_isDeliveredToALegacyManager() throws Exception {
        assertLegacyTrapDelivered("SHA", null);
    }

    private void assertLegacyTrapDelivered(String authProtocol, String privProtocol) throws Exception {
        try (var receiver = new V3TrapReceiver()) {
            receiver.addUser(
                ENGINE_ID,
                "legacy",
                AbstractSnmpTask.AuthProtocol.fromString(authProtocol),
                "legacy-auth-pass",
                privProtocol != null ? AbstractSnmpTask.PrivProtocol.fromString(privProtocol) : null,
                privProtocol != null ? "legacy-priv-pass" : null
            );

            v3Trap(receiver.port(), "legacy", ENGINE_ID, authProtocol + "-" + privProtocol, authProtocol, privProtocol).run(runContextFactory.of());
            var pdu = receiver.poll(5000);

            assertThat(pdu, notNullValue());
            assertThat(pdu.getVariable(new OID("1.3.6.1.2.1.1.5.0")), is(new OctetString(authProtocol + "-" + privProtocol)));
            // Enabled for that run only, not for every SNMP4J user in the worker JVM
            assertThat(SecurityProtocols.getInstance().getAuthenticationProtocol(AuthMD5.ID), nullValue());
            assertThat(SecurityProtocols.getInstance().getAuthenticationProtocol(AuthSHA.ID), nullValue());
        }
    }

    @Test
    void v3TrapWithoutEngineId_isDroppedByAManagerBoundToAFixedEngineId() throws Exception {
        try (var receiver = new V3TrapReceiver()) {
            receiver.addUser(ENGINE_ID, "kestra", "kestra-auth-pass", "kestra-priv-pass");

            v3Trap(receiver.port(), "kestra", null, "random-engine").run(runContextFactory.of());

            assertThat(receiver.poll(1000), nullValue());
        }
    }

    @Test
    void concurrentV3Traps_withDifferentUsers_areBothDelivered() throws Exception {
        try (var receiver = new V3TrapReceiver(); var pool = Executors.newFixedThreadPool(8)) {
            receiver.addUser(ENGINE_ID, "alice", "alice-auth-pass", "alice-priv-pass");
            receiver.addUser(ENGINE_ID, "bob", "bob-auth-pass", "bob-priv-pass");

            var runs = new ArrayList<Callable<Object>>();
            for (var i = 0; i < TRAPS; i++) {
                var user = i % 2 == 0 ? "alice" : "bob";
                var name = user + "-" + i;
                runs.add(() -> v3Trap(receiver.port(), user, ENGINE_ID, name).run(runContextFactory.of()));
            }
            for (var future : pool.invokeAll(runs)) {
                future.get();
            }

            var names = new HashSet<String>();
            for (var i = 0; i < TRAPS; i++) {
                var pdu = receiver.poll(5000);
                assertThat("trap " + i + " of " + TRAPS + " was not delivered", pdu, notNullValue());
                names.add(pdu.getVariable(new OID("1.3.6.1.2.1.1.5.0")).toString());
            }
            assertThat(names, hasSize(TRAPS));
        }
    }

    @Test
    void v3TrapWithInvalidEngineId_failsWithAClearMessage() {
        var e = assertThrows(IllegalArgumentException.class, () -> v3Trap(162, "kestra", "not-hex", "x").run(runContextFactory.of()));

        assertThat(e.getMessage(), containsString("Invalid SNMPv3 engineId 'not-hex'"));
    }
}
