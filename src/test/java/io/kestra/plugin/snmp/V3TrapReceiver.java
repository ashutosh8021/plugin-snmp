package io.kestra.plugin.snmp;

import java.io.IOException;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;

import org.snmp4j.CommandResponderEvent;
import org.snmp4j.MessageDispatcherImpl;
import org.snmp4j.ScopedPDU;
import org.snmp4j.Snmp;
import org.snmp4j.mp.MPv3;
import org.snmp4j.security.AuthHMAC192SHA256;
import org.snmp4j.security.AuthMD5;
import org.snmp4j.security.AuthSHA;
import org.snmp4j.security.PrivAES128;
import org.snmp4j.security.SecurityProtocols;
import org.snmp4j.security.USM;
import org.snmp4j.security.UsmUser;
import org.snmp4j.smi.OID;
import org.snmp4j.smi.OctetString;
import org.snmp4j.smi.UdpAddress;
import org.snmp4j.transport.DefaultUdpTransportMapping;

// Trap receiver that, like `createUser -e <engineID>` in Net-SNMP, only knows each v3 user for one sender engine ID
class V3TrapReceiver implements AutoCloseable {
    private final DefaultUdpTransportMapping transport;
    private final Snmp snmp;
    private final USM usm;
    private final LinkedBlockingQueue<CommandResponderEvent<?>> received = new LinkedBlockingQueue<>();

    V3TrapReceiver() throws IOException {
        // Its own protocols, with the legacy ones an old manager accepts, so the JVM-wide instance is left as the sender finds it
        var protocols = new SecurityProtocols(SecurityProtocols.SecurityProtocolSet.none);
        protocols.addDefaultProtocols();
        protocols.addAuthenticationProtocol(new AuthMD5());
        protocols.addAuthenticationProtocol(new AuthSHA());
        transport = new DefaultUdpTransportMapping(new UdpAddress("127.0.0.1/0"));
        usm = new USM(protocols, new OctetString(MPv3.createLocalEngineID()), 0);
        var dispatcher = new MessageDispatcherImpl();
        dispatcher.addMessageProcessingModel(new MPv3(usm));
        snmp = new Snmp(dispatcher, transport);
        snmp.addCommandResponder(received::add);
        transport.listen();
    }

    int port() {
        return transport.getListenAddress().getPort();
    }

    void addUser(String engineIdHex, String username, String authPassword, String privPassword) {
        addUser(engineIdHex, username, AuthHMAC192SHA256.ID, authPassword, PrivAES128.ID, privPassword);
    }

    void addUser(String engineIdHex, String username, OID authProtocol, String authPassword, OID privProtocol, String privPassword) {
        usm.addUser(
            new OctetString(username),
            SnmpSession.parseEngineId(engineIdHex),
            new UsmUser(
                new OctetString(username),
                authProtocol,
                new OctetString(authPassword),
                privProtocol,
                privPassword != null ? new OctetString(privPassword) : null
            )
        );
    }

    ScopedPDU poll(long timeoutMs) throws InterruptedException {
        var event = received.poll(timeoutMs, TimeUnit.MILLISECONDS);
        return event == null ? null : (ScopedPDU) event.getPDU();
    }

    @Override
    public void close() throws IOException {
        snmp.close();
    }
}
