"""
@brief Modul so spoločnými funkciami pre respondéry.
"""

from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import serialization

from configuration import config

@dataclass
class ResponderIdentity:
    """
    @brief Dátová trieda držiaca identitu respondéra.
    """
    key: Any
    cert: Any


def load_responder_key_and_cert(
    responder_key_path_str: str, responder_crt_path_str: str
) -> ResponderIdentity:
    """
    @brief Pomocná funkcia pre načítanie privátneho kľúča a certifikátu respondéra.
    @param responder_key_path_str Cesta k privátnemu kľúču respondéra.
    @param responder_crt_path_str Cesta k certifikátu respondéra.
    @return Identita respondéra.
    """
    responder_key_path = Path(responder_key_path_str)
    responder_crt_path = Path(responder_crt_path_str)

    with responder_key_path.open("rb") as responder_key_file:
        responder_key = serialization.load_pem_private_key(
            responder_key_file.read(),
            password=None,
        )

    with responder_crt_path.open("rb") as responder_crt_file:
        responder_cert = x509.load_pem_x509_certificate(responder_crt_file.read())

    return ResponderIdentity(key=responder_key, cert=responder_cert)


responder_identity = load_responder_key_and_cert(
        config.responder_key_path, config.responder_crt_path
    )