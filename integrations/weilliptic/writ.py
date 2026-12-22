"""Tool-side Execution checks using the Python WADK's Writ policy engine."""

import base64
import gzip
import hashlib
import json

import httpx
from weil_ai.mcp import SecuredCheckError, wallet_has_purpose
from weil_ai.secured_expr import Atom, parse_secured_expr


class WritUnavailable(RuntimeError):
    """Authority could not be established. Block the tool without claiming a denial."""


def _scope(service: str) -> Atom:
    # Tool configuration names exactly one service. Never evaluate a caller's rule.
    scope = parse_secured_expr(service)
    if not isinstance(scope, Atom) or scope.literal != service:
        raise ValueError("expected a literal Writ scope")
    return scope


async def _validate_result(response: httpx.Response) -> None:
    """The SDK otherwise treats a contract Err or malformed result as False."""
    if response.request.url.path.endswith("/contracts/execute_smartcontract"):
        await response.aread()
        data = response.json()
        if data["status"] not in ("Confirmed", "Finalized"):
            raise WritUnavailable("incomplete identity query")
        result = json.loads(data["txn_result"])["Ok"]
        if type(result) is not bool and result not in ("true", "false"):
            raise WritUnavailable("invalid key_has_purpose response")


class Writ:
    """Use local() for the offline demo. An explicit HTTPS Sentinel URL enables live queries."""

    def __init__(self, sentinel: str, *, transport: httpx.AsyncBaseTransport | None = None):
        if httpx.URL(sentinel).scheme != "https":
            raise ValueError("Writ requires an HTTPS Sentinel URL")
        self._sentinel = sentinel
        self._transport = transport

    @classmethod
    def local(cls, grants: set[tuple[str, str]]) -> "Writ":
        """Simulate only Sentinel's identity applets from (wallet, scope) grants."""

        def applet(org: str) -> str:
            # Synthetic ContractId consisting of a four-byte pod and a 32-byte ID.
            raw = bytes(4) + hashlib.sha256(org.encode()).digest()
            return base64.b32encode(raw).decode().rstrip("=").lower()

        keys = set()
        for address, service in grants:
            scope = _scope(service)
            key = f"{scope.subgroup}_{address}" if scope.subgroup else address
            keys.add((applet(scope.org), key, "Execution"))

        def respond(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/get_applet_address":
                name = json.loads(request.content)["svc_name"]
                if name.startswith("identity::"):
                    return httpx.Response(200, json={"Ok": applet(name.removeprefix("identity::"))})
            if request.url.path == "/contracts/execute_smartcontract":
                # WADK sends one multipart file containing a gzipped transaction.
                file = request.content.split(b"\r\n\r\n", 1)[1].rsplit(b"\r\n--", 1)[0]
                tx = json.loads(gzip.decompress(file))["transaction"]["user_txn"]
                if tx["contract_method"] == "key_has_purpose":
                    args = json.loads(tx["contract_input_bytes"])
                    grant = (tx["contract_address"], args["key"], args["purpose"])
                    return httpx.Response(
                        200,
                        json={"status": "Finalized", "txn_result": json.dumps({"Ok": grant in keys})},
                    )
            return httpx.Response(400)

        return cls("https://simulated.invalid", transport=httpx.MockTransport(respond))

    async def allows(self, address: str, service: str) -> bool:
        """Pass the authenticated caller and tool-defined scope before any side effect."""
        if not address:
            raise WritUnavailable("missing authenticated wallet")
        try:
            _scope(service)
            async with httpx.AsyncClient(
                base_url=self._sentinel,
                transport=self._transport,
                timeout=10,
                event_hooks={"response": [_validate_result]},
            ) as client:
                return await wallet_has_purpose(
                    address, service, purposes=("Execution",), http_client=client
                )
        except (SecuredCheckError, httpx.HTTPError, ValueError) as exc:
            raise WritUnavailable(f"cannot establish Execution permission for {service}") from exc
