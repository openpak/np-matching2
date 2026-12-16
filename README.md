# np-matching2

The PS3 Matching2 agent (the server a console's `matching.np.community.playstation.net` entry points at), an adapter over the
neutral [matchmaking core](https://github.com/openpak/matchmaking): the agent keeps the firmware's wire and login sessions; rooms,
members and search live in the core.

* Plain TCP `:3480` (0x1001, then the session's requests) and TLS `:8443` (the 0x1002 login).
* **Shared TLS listener.** Matching2 firmware and the explicit Matching2 name take priority. An optional 3DS handler accepts other TLS 1.1 connections without SNI. Remaining clients continue to the TLS 1.2 game fallback.
* Titles: Terraria (NPWR04270_00) and Minecraft: PlayStation 3 Edition (NPWR05636_00), each with its own compat group and server status. Room attributes (internal/external bins, searchable ints) and each member's 0x59 live in the matchmaking core, never in this process.
* `client/` is a headless Matching2 client that speaks the console side of the wire.
* HTTP `:8538`: `/healthz`, `DELETE /internal/accounts/{account}/data` (Bearer `ACCOUNT_ERASE_KEY`).

Config in [example.env](example.env). Deploy sample in [deploy/](deploy/). AGPL-3.0-only.

## Optional 3DS account routing

On a listener shared with Nintendo 3DS clients, set the three account variables in
`example.env` under the 3DS heading. Use an RSA console certificate covering the
account, NASC, CBVC and connection-test hosts. Mount the certificate and key
read-only and make the key readable only by the service user. Update the mounted
credentials on rotation and restart the service. Leave all CTR variables unset
to disable the handler. A partial configuration fails startup.

Set `NP_CTR_TARGET` to the private HTTP address of the nn-account adapter, in
`host:port` form. Keep this hop on a trusted network. The handler requires
TLS 1.1 with no SNI, then checks the HTTP host and path on every request.
It accepts the account API and Mii paths, NASC `/ac`, CBVC `/cbvc/` and
the connection check. It rejects unrelated hosts and internal adapter paths.
The public website and named TLS routes keep their own TLS policy.

### Optional 3DS shop forwarding

Set `NP_CTR_SHOP_TARGET` to the private HTTP address of nn-soap v0.2.10 or
newer in `host:port` form. Use a certificate covering the ECS and CCS hosts.
Only ECS SOAP POSTs and CCS title metadata GET/HEAD requests use this target.
Leaving it unset preserves account-only routing. Other shop services and
the full 3DS storefront are unsupported. Rejected hosts produce fixed log
labels without request details.
