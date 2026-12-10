package io.kestra.plugin.snmp;

import org.snmp4j.*;
import org.snmp4j.security.*;
import org.snmp4j.smi.*;
import org.snmp4j.transport.DefaultUdpTransportMapping;

import io.kestra.core.models.annotations.Example;
import io.kestra.core.models.annotations.Plugin;
import io.kestra.core.models.tasks.RunnableTask;
import io.kestra.core.models.tasks.VoidOutput;
import io.kestra.core.runners.RunContext;

import io.swagger.v3.oas.annotations.media.Schema;
import lombok.*;
import lombok.experimental.SuperBuilder;

@SuperBuilder
@EqualsAndHashCode
@ToString
@Getter
@NoArgsConstructor
@Schema(
    title = "Send SNMP trap to manager",
    description = """
        Builds and sends an SNMP v1/v2c/v3 trap to the configured host:port.
        Renders properties with the run context; defaults to localhost:162, version v2c, community public.
        v1/v2c use plaintext communities—use v3 with `SHA256` (or higher) authentication and `AES128` privacy; legacy `MD5`, `SHA` (SHA-1), and `DES` options are deprecated.
        For SNMPv3 traps, set `v3.engineId` when the manager binds the v3 user to a fixed engine ID; otherwise a random engine ID is generated per run."""
)
@Plugin(
    examples = {
        @Example(
            title = "Send SNMPv3 trap on error using SHA256 and AES128",
            full = true,
            code = """
                    id: snmp-trap-on-failure
                    namespace: monitoring

                    tasks:
                      - id: risky
                        type: io.kestra.plugin.scripts.shell.Commands
                        commands:
                          - 'exit 1'

                    errors:
                      - id: send-trap
                        type: io.kestra.plugin.snmp.SendTrap
                        host: "snmp.manager.local"
                        port: 162
                        snmpVersion: "v3"
                        v3:
                          username: "{{ secret('SNMP_USERNAME') }}"
                          authProtocol: "SHA256"
                          authPassword: "{{ secret('SNMP_AUTH_PASSWORD') }}"
                          privProtocol: "AES128"
                          privPassword: "{{ secret('SNMP_PRIV_PASSWORD') }}"
                        trapOid: "1.3.6.1.4.1.8072.2.3.0.1"
                        bindings:
                          - oid: "1.3.6.1.2.1.1.3.0"
                            value: "12345"
                          - oid: "1.3.6.1.4.1.8072.2.3.2.1"
                            value: "FAILED"
                """
        ),
        @Example(
            title = "Send an SNMPv3 trap to a manager that binds the user to a fixed engine ID",
            full = true,
            code = """
                    id: snmpv3-trap-fixed-engine
                    namespace: company.team

                    tasks:
                      - id: trap
                        type: io.kestra.plugin.snmp.SendTrap
                        host: "nms.example.com"
                        port: 162
                        snmpVersion: "v3"
                        trapOid: "1.3.6.1.4.1.8072.2.3.0.1"
                        v3:
                          username: kestra
                          engineId: "{{ secret('SNMP_ENGINE_ID') }}"
                          authProtocol: SHA256
                          authPassword: "{{ secret('SNMP_AUTH_PASSWORD') }}"
                          privProtocol: AES128
                          privPassword: "{{ secret('SNMP_PRIV_PASSWORD') }}"
                        bindings:
                          - oid: "1.3.6.1.2.1.1.5.0"
                            value: "{{ flow.id }}"
                """
        )
    }
)
public class SendTrap extends AbstractSnmpTask implements RunnableTask<VoidOutput> {
    @Override
    public VoidOutput run(RunContext runContext) throws Exception {
        var rHost = runContext.render(this.host).as(String.class).orElse("localhost");
        var rPort = runContext.render(this.port).as(Integer.class).orElse(162);
        var rVersion = runContext.render(this.snmpVersion).as(String.class).orElse("v2c");
        var rTrapOid = runContext.render(this.trapOid).as(String.class).orElseThrow();
        var rTimeout = runContext.render(this.timeoutMs).as(Integer.class).orElse(1500);
        var rBindings = runContext.render(this.bindings).asList(AbstractSnmpTask.VarBind.class);
        var rV3 = runContext.render(this.v3).as(AbstractSnmpTask.V3Security.class).orElse(null);

        Address targetAddress = new UdpAddress(rHost + "/" + rPort);
        TransportMapping<UdpAddress> transport = new DefaultUdpTransportMapping();

        try (var snmp = SnmpSession.open(transport, rV3 != null ? rV3.getEngineId() : null)) {
            transport.listen();

            SnmpVersion ver = SnmpVersion.fromString(rVersion);
            SnmpVersion.Built built = ver.build(
                runContext, targetAddress, rTimeout,
                rTrapOid, rBindings,
                rV3,
                runContext.render(this.community).as(String.class).orElse("public"),
                snmp
            );

            snmp.send(built.getPdu(), built.getTarget());

            runContext.logger().info("SNMP trap sent to {}:{}", rHost, rPort);

            return null;
        }
    }
}
