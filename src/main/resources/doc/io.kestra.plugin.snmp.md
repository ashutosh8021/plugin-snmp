# How to use the SNMP plugin

Send SNMP traps and inform notifications from Kestra flows.

## Common properties

Set `host` (default `localhost`) and `port` (default `162`). Set `snmpVersion` to `v2c` (default), `v1` (`SendTrap` only), or `v3` (`SendTrap`). For SNMPv1/v2c, set `community` (v1/v2c transmit community strings in plaintext; store credentials as [secrets](https://kestra.io/docs/concepts/secret)). For SNMPv3 (`SendTrap`), configure the `v3` object with `username` (required), `authProtocol` and `authPassword` for authentication, and `privProtocol` and `privPassword` for encryption:
- **Authentication (`authProtocol`)**: prefer `SHA256`, `SHA384`, or `SHA512` (`SHA224` is also supported). `MD5` and `SHA` (SHA-1) are legacy, cryptographically weak (CWE-327), and deprecated — retained only for compatibility with old devices that support no stronger algorithm.
- **Privacy (`privProtocol`)**: prefer `AES128`. `AES192` and `AES256` are also supported, but use SNMP4J's non-standard key extension (RFC 3826 standardizes only AES-128) and must match what your receiving manager expects. `DES` is legacy, cryptographically weak (CWE-327, 56-bit key), and deprecated — retained only for compatibility with old devices that support no stronger algorithm.

Set `timeoutMs` to control the send timeout (default 1500 ms). Set connection properties on each task.

## Tasks

`SendTrap` sends a fire-and-forget SNMP v1/v2c/v3 trap — set `trapOid` (required). Add variable bindings via `bindings` (a list of objects with `oid` and `value`). For SNMPv3 traps, the sender engine ID is random per run unless `v3.engineId` is set (see below).

`SendInform` sends an SNMPv2c inform (`snmpVersion: "v2c"`) and waits for an acknowledgement — supports the common target, `community`, `trapOid`, `bindings`, and `timeoutMs` properties plus `retries` (default 1). The output includes `acknowledged` (boolean), `error`, and `responseText`.

## SNMPv3 engine ID

An SNMPv3 trap is authenticated with the sender's engine ID. By default each run uses a new random engine ID, so a manager that binds the v3 user to a fixed engine ID (`createUser -e <engineID>` in Net-SNMP, and most enterprise NMS setups) drops the traps, while `SendTrap` still succeeds. Set `v3.engineId` to the hex engine ID configured on the manager (5 to 32 octets, e.g. `80001f8880c0a80001`), ideally from a secret.

With `engineId` set, the trap's engine time follows the worker's wall clock, so it keeps increasing across runs. Keep worker clocks in sync (NTP): a manager drops a trap whose engine time is more than 150 seconds behind the last one it received for that engine ID.
