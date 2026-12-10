# How to use the SNMP plugin

Send SNMP traps and inform notifications from Kestra flows.

## Common properties

Set `host` (default `localhost`) and `port` (default `162`). Set `snmpVersion` to `v2c` (default) or `v3`. For SNMPv2c, set `community`. For SNMPv3, configure the `v3` object with `username` (required), `authProtocol` and `authPassword` for authentication, and `privProtocol` and `privPassword` for encryption. Set `timeoutMs` to control the send timeout (default 1500 ms). Set connection properties on each task.

## Tasks

`SendTrap` sends a fire-and-forget SNMP trap — set `trapOid` (required). Add variable bindings via `bindings` (a list of objects with `oid` and `value`).

`SendInform` sends an SNMP inform and waits for an acknowledgement — same properties as `SendTrap` plus `retries` (default 1). The output includes `acknowledged` (boolean), `error`, and `responseText`.

## SNMPv3 engine ID

An SNMPv3 trap is authenticated with the sender's engine ID. By default each run uses a new random engine ID, so a manager that binds the v3 user to a fixed engine ID (`createUser -e <engineID>` in Net-SNMP, and most enterprise NMS setups) drops the traps, while `SendTrap` still succeeds. Set `v3.engineId` to the hex engine ID configured on the manager (5 to 32 octets, e.g. `80001f8880c0a80001`), ideally from a secret.

With `engineId` set, the trap's engine time follows the worker's wall clock, so it keeps increasing across runs. Keep worker clocks in sync (NTP): a manager drops a trap whose engine time is more than 150 seconds behind the last one it received for that engine ID.

For `SendInform` the manager is the authoritative engine and its engine ID is discovered, so `engineId` only sets the local engine ID.
