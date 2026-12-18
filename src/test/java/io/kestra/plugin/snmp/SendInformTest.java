package io.kestra.plugin.snmp;

import java.util.List;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import io.kestra.core.junit.annotations.KestraTest;
import io.kestra.core.models.property.Property;
import io.kestra.core.runners.RunContextFactory;

import jakarta.inject.Inject;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.*;

@KestraTest
class SendInformTest {
    @Inject
    RunContextFactory runContextFactory;

    @Test
    void testInform() throws Exception {
        SendInform task = SendInform.builder()
            .host(Property.ofValue("localhost"))
            .port(Property.ofValue(162))
            .snmpVersion(Property.ofValue("v2c"))
            .community(Property.ofValue("public"))
            .trapOid(Property.ofValue("1.3.6.1.4.1.8072.2.3.0.1"))
            .bindings(
                Property.ofValue(
                    List.of(
                        AbstractSnmpTask.VarBind.builder().oid(Property.ofValue("1.3.6.1.2.1.1.3.0")).value(Property.ofValue("100")).build()
                    )
                )
            )
            .build();

        SendInform.Output output = task.run(runContextFactory.of());
        assertThat(output.isAcknowledged(), is(true));
    }

    @ParameterizedTest(name = "auth {1}, priv {3}")
    @CsvSource(
        {
            "kestra, SHA256, kestra-auth-pass, AES128, kestra-priv-pass",
            "legacymd5, MD5, legacy-auth-pass, DES, legacy-priv-pass",
            "legacysha, SHA, legacy-auth-pass, AES128, legacy-priv-pass"
        }
    )
    void testInformV3(String username, String authProtocol, String authPassword, String privProtocol, String privPassword) throws Exception {
        var task = SendInform.builder()
            .host(Property.ofValue("localhost"))
            .port(Property.ofValue(162))
            .snmpVersion(Property.ofValue("v3"))
            .v3(
                Property.ofValue(
                    AbstractSnmpTask.V3Security.builder()
                        .username(username)
                        .authProtocol(authProtocol)
                        .authPassword(authPassword)
                        .privProtocol(privProtocol)
                        .privPassword(privPassword)
                        .build()
                )
            )
            .trapOid(Property.ofValue("1.3.6.1.4.1.8072.2.3.0.1"))
            .bindings(
                Property.ofValue(
                    List.of(
                        AbstractSnmpTask.VarBind.builder().oid(Property.ofValue("1.3.6.1.2.1.1.3.0")).value(Property.ofValue("100")).build()
                    )
                )
            )
            .build();

        var output = task.run(runContextFactory.of());
        assertThat(output.isAcknowledged(), is(true));
    }
}
