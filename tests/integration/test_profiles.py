import pytest
from httpx import AsyncClient


ALL_MODULE_KEYS = [
    "dns_scanner",
    "port_scanner",
    "service_scanner",
    "technology_scanner",
    "header_scanner",
    "security_header_scanner",
    "tls_scanner",
    "robots_scanner",
    "directory_scanner",
    "sensitive_file_scanner",
    "sqli_scanner",
    "xss_scanner",
    "http_method_scanner",
    "open_redirect_scanner",
    "email_security_scanner",
    "api_security_scanner",
]


@pytest.mark.asyncio
async def test_create_profile_accepts_every_registered_module(
    client: AsyncClient, standard_user_headers: dict
):
    response = await client.post(
        "/api/v1/profiles",
        json={
            "name": "All current scanners",
            "description": "Regression coverage for the profile module constraint.",
            "module_keys": ALL_MODULE_KEYS,
            "settings": {},
        },
        headers=standard_user_headers,
    )

    assert response.status_code == 201, response.text
    assert set(response.json()["module_keys"]) == set(ALL_MODULE_KEYS)
